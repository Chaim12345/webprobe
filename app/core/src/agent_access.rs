//! What a connected agent may do (#2105): the user's control over the tools
//! that are called from outside, through the REST API and the MCP server.
//!
//! A connection is the API key a request was signed in with. What a client
//! says about itself, such as the name an MCP client sends, is no proof of
//! who it is and decides nothing here. For each connection the user can
//! choose the tools, pause it, and look at its calls.
//!
//! [`run`] is the one place where a call from outside reaches the catalog,
//! so there is no way in around the check. A connection nobody has set up
//! may use every tool, as before.
//!
//! This keeps a connected agent within bounds. It does not hold back a
//! program that runs as the same user and can read files by itself, nor an
//! agent that may use a tool that runs code (`extension_load`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Instant;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::agent::artex::catalog;
use crate::agent::artex::model::ToolSpec;
use crate::burp_config::ApiConfig;
use crate::net::Shared;
use webprobe_support::sync::Mutex;

/// The calls kept for the list, over all connections.
pub const MAX_CALLS: usize = 500;
/// The arguments shown of one call, and the longest value.
const MAX_ARGS: usize = 24;
const MAX_VALUE: usize = 160;

/// Who calls.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Connection {
    /// The holder of an API key, by [`key_id`].
    Key(String),
    /// Everybody who calls without a key while the API needs none.
    Keyless,
    /// The MCP server on this process's own standard input.
    Local,
}

impl Connection {
    /// The connection of the API key `key`.
    pub fn of_key(key: &str) -> Connection {
        Connection::Key(key_id(key))
    }

    /// Its name in the settings file.
    fn id(&self) -> &str {
        match self {
            Connection::Key(id) => id,
            Connection::Keyless => "keyless",
            Connection::Local => "local",
        }
    }
}

const KEY_ID: &str = "sha256:";

/// What stands for an API key where the key itself has no place. It is made
/// from the key that the REST API has already found to be right, in
/// constant time, so looking it up tells a caller nothing about a key.
pub fn key_id(key: &str) -> String {
    let digest = Sha256::digest(key.as_bytes());
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    format!("{KEY_ID}{hex}")
}

/// What the user set up for a connection.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Setup {
    #[serde(default)]
    pub name: String,
    /// The tools it may call, by name; `None` is every tool. A tool that a
    /// later version adds is not on a list until the user puts it there.
    #[serde(default)]
    pub tools: Option<BTreeSet<String>>,
    #[serde(default)]
    pub paused: bool,
    /// A new connection for which the user has not chosen yet, see
    /// [`AgentAccess::hold_new`]. It may do nothing until then.
    #[serde(default)]
    pub undecided: bool,
}

impl Setup {
    /// It keeps the connection from something.
    pub fn limits(&self) -> bool {
        self.paused || self.tools.is_some()
    }
}

/// Why the setups cannot be read or saved.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{file} cannot be {what}: {reason}")]
pub struct FileError {
    file: String,
    what: &'static str,
    reason: String,
}

impl FileError {
    fn new(file: &Path, what: &'static str, reason: impl ToString) -> FileError {
        FileError {
            file: file.display().to_string(),
            what,
            reason: reason.to_string(),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct UserFile {
    version: u32,
    connections: BTreeMap<String, Setup>,
}

const VERSION: u32 = 1;

fn read(file: &Path) -> Result<BTreeMap<String, Setup>, FileError> {
    let text = match std::fs::read_to_string(file) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => return Err(FileError::new(file, "read", e)),
    };
    let read: UserFile =
        serde_json::from_str(&text).map_err(|e| FileError::new(file, "read", e))?;
    if read.version != VERSION {
        let why = format!("version {} is not known here", read.version);
        return Err(FileError::new(file, "read", why));
    }
    Ok(read.connections)
}

fn write(file: &Path, connections: &BTreeMap<String, Setup>) -> Result<(), FileError> {
    let failed = |e: std::io::Error| FileError::new(file, "written", e);
    let text = serde_json::to_string_pretty(&UserFile {
        version: VERSION,
        connections: connections.clone(),
    })
    .map_err(|e| FileError::new(file, "written", e))?;
    if let Some(dir) = file.parent() {
        std::fs::create_dir_all(dir).map_err(failed)?;
    }
    webprobe_support::files::write_private_atomic(file, text.as_bytes()).map_err(failed)
}

static USER_FILE: Mutex<Option<PathBuf>> = Mutex::new(None);

/// Where this process keeps the setups. The desktop app and the headless
/// programs call this once at their start; without the call (tests) they
/// live in memory only.
pub fn use_user_file(file: Option<PathBuf>) {
    *USER_FILE.lock() = file;
}

/// `agent-connections.json` in the settings folder. Not in a project: one
/// that is opened, by an agent too, must not bring other rights along.
pub fn default_user_file() -> Option<PathBuf> {
    webprobe_support::paths::config_dir().map(|dir| dir.join("agent-connections.json"))
}

fn left_over(by_id: &BTreeMap<String, Setup>, present: &[Connection]) -> Vec<(String, Setup)> {
    by_id
        .iter()
        // Only keys go away; the other two are always possible.
        .filter(|(id, setup)| id.starts_with(KEY_ID) && setup.limits())
        .filter(|(id, _)| present.iter().all(|c| c.id() != id.as_str()))
        .map(|(id, setup)| (id.clone(), setup.clone()))
        .collect()
}

#[derive(Default)]
struct Setups {
    file: Option<PathBuf>,
    /// Why the file could not be read. Nobody may call a tool then: "not
    /// set up" would mean every tool.
    unreadable: Option<FileError>,
    /// The last change is not in the file: reading it again would undo it.
    unsaved: bool,
    by_id: BTreeMap<String, Setup>,
}

impl Setups {
    fn open(file: Option<PathBuf>) -> Setups {
        let mut setups = Setups {
            file,
            ..Setups::default()
        };
        setups.reload();
        setups
    }

    fn reload(&mut self) {
        let Some(file) = &self.file else {
            return;
        };
        match read(file) {
            Ok(by_id) => {
                self.by_id = by_id;
                self.unreadable = None;
            }
            Err(e) => {
                tracing::warn!("{e}");
                self.unreadable = Some(e);
            }
        }
    }
}

/// How a call ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ended {
    Running,
    Ok,
    /// The tool said no or failed.
    Failed,
    /// It was not carried out.
    Refused(Refusal),
}

/// A call as the list shows it, without secrets: see [`shown`].
#[derive(Clone, Debug)]
pub struct Call {
    pub id: u64,
    /// Seconds since 1970.
    pub at: u64,
    pub connection: Connection,
    pub tool: String,
    pub args: Vec<(String, String)>,
    pub ended: Ended,
    pub ms: u64,
    /// How often in a row it was refused like this, for a page that asks
    /// again every few seconds.
    pub times: u32,
}

struct Running {
    id: u64,
    connection: Connection,
    cancel: Arc<AtomicBool>,
}

/// What the slot holds. Public only because the slot derefs to it.
pub struct AccessState {
    setups: Mutex<Setups>,
    calls: Mutex<VecDeque<Call>>,
    running: Mutex<Vec<Running>>,
    /// The connections the running API lets in. The settings can change
    /// meanwhile: a key that is gone there still signs in until a restart.
    serving: Mutex<Vec<Connection>>,
    /// The Repeater tabs that were made from outside, by their id, and by
    /// whom. For this session: a tab gets another id when a project is
    /// opened again.
    tabs: Mutex<BTreeMap<u64, Connection>>,
    last_id: AtomicU64,
}

impl Default for AccessState {
    fn default() -> Self {
        AccessState::with(USER_FILE.lock().clone())
    }
}

impl AccessState {
    fn with(file: Option<PathBuf>) -> AccessState {
        AccessState {
            setups: Mutex::new(Setups::open(file)),
            calls: Mutex::default(),
            running: Mutex::default(),
            serving: Mutex::default(),
            tabs: Mutex::default(),
            last_id: AtomicU64::new(0),
        }
    }
}

crate::net::tool_slot!(
    /// The connections of `Shared`, as a tool-state slot.
    pub AgentAccess(AccessState)
);

/// The connections of `shared`.
pub fn access(shared: &Shared) -> AgentAccess {
    shared.tool_state.get_or_insert()
}

/// Why a call is not carried out, in words for the agent.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error(
        "the user has paused this connection in WebProbe; nothing was done. Wait until they let it go on"
    )]
    Paused,
    #[error(
        "the user has not chosen yet in WebProbe what this new connection may do; nothing was done"
    )]
    Undecided,
    #[error("the user does not allow this connection the tool {0}; nothing was done")]
    NotAllowed(String),
    #[error("WebProbe cannot read which tools this connection may use, so it may use none: {0}")]
    Unreadable(FileError),
}

impl AgentAccess {
    /// The state with its setups in `file`, or in memory.
    #[cfg(test)]
    fn with_file(file: Option<PathBuf>) -> AgentAccess {
        AgentAccess(Arc::new(AccessState::with(file)))
    }

    /// What is set up for `connection`; `None` for one nobody has set up.
    pub fn setup(&self, connection: &Connection) -> Option<Setup> {
        self.setups.lock().by_id.get(connection.id()).cloned()
    }

    /// Why the setups cannot be read, when that is so.
    pub fn problem(&self) -> Option<String> {
        self.setups
            .lock()
            .unreadable
            .as_ref()
            .map(ToString::to_string)
    }

    /// Set `connection` up, or with `None` forget what was. It holds from the
    /// next call on; a pause also stops the calls that are running. The file
    /// is read again first, so what another WebProbe saved is kept. Should
    /// saving fail, the change holds in this process all the same: a pause
    /// must not depend on the disk.
    pub fn set(&self, connection: &Connection, setup: Option<Setup>) -> Result<(), FileError> {
        let paused = setup.as_ref().is_some_and(|s| s.paused);
        let id = connection.id().to_string();
        let saved = self.change(|by_id| {
            match setup {
                Some(setup) => by_id.insert(id, setup),
                None => by_id.remove(&id),
            };
        });
        if paused {
            for call in self.running.lock().iter() {
                if call.connection == *connection {
                    call.cancel.store(true, Ordering::SeqCst);
                }
            }
        }
        saved
    }

    /// Change the setups in one step, and save them.
    fn change(&self, change: impl FnOnce(&mut BTreeMap<String, Setup>)) -> Result<(), FileError> {
        {
            let mut setups = self.setups.lock();
            if !setups.unsaved {
                setups.reload();
            }
            change(&mut setups.by_id);
            let saved = match (&setups.unreadable, &setups.file) {
                (Some(e), _) => Err(e.clone()),
                (None, Some(file)) => write(file, &setups.by_id),
                (None, None) => Ok(()),
            };
            setups.unsaved = setups.unreadable.is_none() && saved.is_err();
            saved
        }
    }

    /// The limits of keys that were removed: neither in the settings `api`,
    /// whether they are asked for at the moment or not, nor let in by the
    /// running API.
    pub fn left_over(&self, api: &ApiConfig) -> Vec<(String, Setup)> {
        let there = self.there(api);
        left_over(&self.setups.lock().by_id, &there)
    }

    fn there(&self, api: &ApiConfig) -> Vec<Connection> {
        let mut there: Vec<Connection> = api.keys.iter().map(|k| Connection::of_key(k)).collect();
        there.extend(self.serving());
        there
    }

    /// Hold back a connection that nobody has set up and that may be in the
    /// place of a limited one, which must not start with every tool without
    /// a word: a new key when limits of a removed one are left over, and
    /// access without a key when any key is limited. Where nothing is
    /// limited, a new connection may do all, as before. For a program with a
    /// window, where the user can choose.
    pub fn hold_new(&self, api: &ApiConfig) -> Result<(), FileError> {
        let there = self.there(api);
        let hold = |by_id: &BTreeMap<String, Setup>| -> Vec<String> {
            let removed = !left_over(by_id, &there).is_empty();
            let limited = by_id
                .iter()
                .any(|(id, setup)| id.starts_with(KEY_ID) && setup.limits());
            connections(api)
                .iter()
                .filter(|c| match c {
                    Connection::Key(_) => removed,
                    Connection::Keyless => limited,
                    Connection::Local => false,
                })
                .map(|c| c.id().to_string())
                .filter(|id| !by_id.contains_key(id))
                .collect()
        };
        if hold(&self.setups.lock().by_id).is_empty() {
            return Ok(());
        }
        self.change(|by_id| {
            for id in hold(by_id) {
                let held = Setup {
                    undecided: true,
                    ..Setup::default()
                };
                by_id.insert(id, held);
            }
        })
    }

    /// Note that each connection of `api` which is not held back may do all,
    /// as it does from now on: it is not new any more when a limited key is
    /// removed later. What was noted so for keys that are gone is dropped.
    fn settle(&self, api: &ApiConfig) -> Result<(), FileError> {
        let there = self.there(api);
        let plain = |setup: &Setup| *setup == Setup::default();
        let gone = |id: &str| id.starts_with(KEY_ID) && there.iter().all(|c| c.id() != id);
        let present = connections(api);
        let settled = {
            let setups = self.setups.lock();
            present.iter().all(|c| setups.by_id.contains_key(c.id()))
                && !setups.by_id.iter().any(|(id, s)| plain(s) && gone(id))
        };
        if settled {
            return Ok(());
        }
        self.change(|by_id| {
            by_id.retain(|id, setup| !(plain(setup) && gone(id)));
            for connection in &present {
                by_id.entry(connection.id().to_string()).or_default();
            }
        })
    }

    /// Give `connection` the setup that `left` has, which is then gone.
    pub fn take_over(&self, connection: &Connection, left: &str) -> Result<(), FileError> {
        self.change(|by_id| {
            if let Some(setup) = by_id.remove(left) {
                by_id.insert(connection.id().to_string(), setup);
            }
        })
    }

    /// Forget the setup of a key that is gone.
    pub fn forget(&self, left: &str) -> Result<(), FileError> {
        self.change(|by_id| {
            by_id.remove(left);
        })
    }

    /// Whether `connection` may call `tool` now.
    pub fn check(&self, connection: &Connection, tool: &str) -> Result<(), Refusal> {
        let setups = self.setups.lock();
        if let Some(e) = &setups.unreadable {
            return Err(Refusal::Unreadable(e.clone()));
        }
        let Some(setup) = setups.by_id.get(connection.id()) else {
            return Ok(());
        };
        if setup.paused {
            return Err(Refusal::Paused);
        }
        if setup.undecided {
            return Err(Refusal::Undecided);
        }
        match &setup.tools {
            Some(tools) if !tools.contains(tool) => Err(Refusal::NotAllowed(tool.to_string())),
            _ => Ok(()),
        }
    }

    /// The newest calls, at most `most`, newest first.
    pub fn calls(&self, most: usize) -> Vec<Call> {
        self.calls.lock().iter().rev().take(most).cloned().collect()
    }

    pub fn clear_calls(&self) {
        // One that is running stays, so that its end is seen.
        self.calls.lock().retain(|c| c.ended == Ended::Running);
    }

    /// Count a refusal that is the same as this connection's last entry
    /// there, so that a page which keeps asking does not push the calls out
    /// of the list.
    fn again(&self, connection: &Connection, tool: &str, ended: &Ended) -> bool {
        let mut calls = self.calls.lock();
        let last = calls.iter_mut().rev().find(|c| c.connection == *connection);
        let Some(last) = last.filter(|c| {
            matches!(ended, Ended::Refused(_))
                && c.tool == tool
                && c.args.is_empty()
                && c.ended == *ended
        }) else {
            return false;
        };
        last.times = last.times.saturating_add(1);
        last.at = crate::util::now_secs();
        true
    }

    /// The API has started and lets these in, or has stopped.
    pub(crate) fn serve(&self, connections: Vec<Connection>) {
        *self.serving.lock() = connections;
    }

    /// The Repeater tabs an agent has made, each with the name the user
    /// gave its connection, which can be empty.
    pub fn made_tabs(&self) -> BTreeMap<u64, String> {
        let tabs = self.tabs.lock().clone();
        if tabs.is_empty() {
            return BTreeMap::new();
        }
        let setups = self.setups.lock();
        let name = |c: &Connection| setups.by_id.get(c.id()).map(|s| s.name.clone());
        tabs.into_iter()
            .map(|(id, c)| (id, name(&c).unwrap_or_default()))
            .collect()
    }

    /// The connections the running API lets in.
    pub fn serving(&self) -> Vec<Connection> {
        self.serving.lock().clone()
    }

    /// Put a call on the list, and on the one a pause stops.
    fn begin(
        &self,
        connection: &Connection,
        tool: &str,
        args: Vec<(String, String)>,
        cancel: &Arc<AtomicBool>,
    ) -> Begun<'_> {
        let id = self.last_id.fetch_add(1, Ordering::Relaxed) + 1;
        self.running.lock().push(Running {
            id,
            connection: connection.clone(),
            cancel: cancel.clone(),
        });
        let mut calls = self.calls.lock();
        if calls.len() >= MAX_CALLS {
            calls.pop_front();
        }
        calls.push_back(Call {
            id,
            at: crate::util::now_secs(),
            connection: connection.clone(),
            tool: tool.to_string(),
            args,
            ended: Ended::Running,
            ms: 0,
            times: 1,
        });
        Begun {
            access: self,
            id,
            started: Instant::now(),
            // What stands if the tool does not come back.
            ended: Ended::Failed,
        }
    }
}

/// A call that has begun; its end is noted when this is dropped.
struct Begun<'a> {
    access: &'a AgentAccess,
    id: u64,
    started: Instant,
    ended: Ended,
}

impl Drop for Begun<'_> {
    fn drop(&mut self) {
        self.access.running.lock().retain(|r| r.id != self.id);
        let mut calls = self.access.calls.lock();
        if let Some(call) = calls.iter_mut().rev().find(|c| c.id == self.id) {
            call.ended = self.ended.clone();
            call.ms = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        }
    }
}

/// The connections an API with these settings can have.
pub fn connections(api: &ApiConfig) -> Vec<Connection> {
    if api.insecure_mode {
        return vec![Connection::Keyless];
    }
    api.keys.iter().map(|k| Connection::of_key(k)).collect()
}

/// For a program with a window, before it starts the API with `api`: hold
/// back who is new in the place of a limited key ([`AgentAccess::hold_new`]).
/// All others are known from now on.
pub fn before_start(shared: &Shared, api: &ApiConfig) {
    let access = access(shared);
    if let Err(e) = access.hold_new(api).and_then(|()| access.settle(api)) {
        shared.log(&format!(
            "Connected agents: what holds for a new API key was not saved: {e}"
        ));
    }
}

/// The catalog as `connection` sees it: the tools it may use. A paused one
/// sees them too; each call says that it is paused.
pub fn list(shared: &Shared, connection: &Connection) -> Value {
    let mut listed = catalog::list();
    let setup = access(shared).setup(connection);
    if let Some(allowed) = setup.and_then(|s| s.tools)
        && let Some(tools) = listed["tools"].as_array_mut()
    {
        tools.retain(|t| {
            t["name"]
                .as_str()
                .is_some_and(|name| allowed.contains(name))
        });
    }
    listed
}

/// Carry out one call from outside, when the user lets `connection` make it.
/// The answer has the catalog's form, a refusal too, so that an agent reads
/// the reason.
pub fn run(
    shared: &Arc<Shared>,
    connection: &Connection,
    caller: &catalog::Caller<'_>,
    name: &str,
    args: Value,
) -> Value {
    through(
        &access(shared),
        connection,
        name,
        &args,
        &caller.cancel,
        |args| {
            let answer = catalog::run(shared, caller, name, args);
            mark(shared, connection, name, &answer);
            answer
        },
    )
}

/// The highlight of an Organizer item that was made from outside, an index
/// into Burp's colours.
pub const MADE_HIGHLIGHT: u8 = 4;

/// Mark what a call has made, so that the user can tell it from their own
/// (#2105). The answer names it: the lists before and after would take in
/// what the user added at that moment. The session a program has with itself
/// needs no marks.
fn mark(shared: &Shared, connection: &Connection, tool: &str, answer: &Value) {
    if *connection == Connection::Local || answer["ok"] != true {
        return;
    }
    let content = answer["content"].as_str().unwrap_or_default();
    let made = serde_json::from_str::<Value>(content).ok();
    let Some(id) = made.and_then(|v| v["id"].as_u64()) else {
        return;
    };
    match tool {
        "repeater_create" => {
            let access = access(shared);
            let mut tabs = access.tabs.lock();
            if tabs.len() >= MAX_CALLS {
                let open: BTreeSet<u64> = shared.repeaters.lock().iter().map(|t| t.id).collect();
                tabs.retain(|id, _| open.contains(id));
            }
            tabs.insert(id, connection.clone());
        }
        "organizer_add" => {
            let organizer = shared.organizer();
            organizer.lock().set_highlight(id, Some(MADE_HIGHLIGHT));
        }
        _ => {}
    }
}

/// The same for what a REST route does without a tool's help: `tool` is the
/// one that would do it. The list has what is refused and what starts
/// something, not each look at a page that asks again every few seconds.
pub fn gate(shared: &Shared, connection: &Connection, tool: &str) -> Result<(), Refusal> {
    let access = access(shared);
    let answer = access.check(connection, tool);
    let ended = match &answer {
        Err(refusal) => Ended::Refused(refusal.clone()),
        Ok(()) if tool == "scan_start" => Ended::Ok,
        Ok(()) => return answer,
    };
    if !access.again(connection, tool, &ended) {
        access
            .begin(connection, tool, Vec::new(), &Arc::default())
            .ended = ended;
    }
    answer
}

fn through(
    access: &AgentAccess,
    connection: &Connection,
    name: &str,
    args: &Value,
    cancel: &Arc<AtomicBool>,
    act: impl FnOnce(Value) -> Value,
) -> Value {
    let known = tools().iter().any(|s| s.name == name);
    // Not a name the client made up: it could hold anything.
    let tool = if known { name } else { "(no such tool)" };
    // Listed first and checked then: a pause that comes in between finds
    // the call and stops it, and one that came before is seen here.
    let mut begun = access.begin(connection, tool, shown(args), cancel);
    if let Err(refusal) = access.check(connection, name) {
        let said = refusal.to_string();
        begun.ended = Ended::Refused(refusal);
        return json!({
            "ok": false,
            "tool": name,
            "content": said,
            "sends": 0,
            "history": [],
        });
    }
    let answer = act(args.clone());
    begun.ended = if answer["ok"] == true {
        Ended::Ok
    } else {
        Ended::Failed
    };
    answer
}

/// Arguments whose text says what a call does and is no place for a secret.
const PLAIN_ARGS: &[&str] = &[
    "action",
    "attack_type",
    "colour",
    "confidence",
    "direction",
    "format",
    "highlight",
    "kind",
    "language",
    "location",
    "method",
    "mode",
    "severity",
    "sort",
    "speed",
    "state",
    "status",
];

/// The arguments of a call as the list shows them. Secrets can stand in any
/// text (a raw request, a cookie, a key, a word list), so this names what is
/// shown and leaves out the rest: numbers and switches, a few short words
/// ([`PLAIN_ARGS`]), a server's name, and of an address the server. Of any
/// other text only its length.
pub fn shown(args: &Value) -> Vec<(String, String)> {
    let Some(args) = args.as_object() else {
        return Vec::new();
    };
    let mut out: Vec<(String, String)> = args
        .iter()
        .take(MAX_ARGS)
        .map(|(name, value)| (arg_name(name), shown_value(name, value)))
        .collect();
    if args.len() > MAX_ARGS {
        out.push(("...".into(), format!("{} more", args.len() - MAX_ARGS)));
    }
    out
}

/// A name of an argument, unless it is none: a client can send any text.
fn arg_name(name: &str) -> String {
    if name.len() <= 40 && word(name) {
        name.to_string()
    } else {
        "(another name)".into()
    }
}

fn word(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn shown_value(name: &str, value: &Value) -> String {
    match value {
        Value::Null => "null".into(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(text) => shown_text(name, text),
        Value::Array(items) => {
            let few: Vec<String> = items.iter().take(3).map(|v| shown_value(name, v)).collect();
            let more = items.len().saturating_sub(few.len());
            let mut out = few.join(", ");
            if more > 0 {
                out.push_str(&format!(", and {more} more"));
            }
            cut(&format!("[{out}]"))
        }
        // Its names can be anything too: headers, variables.
        Value::Object(fields) => format!("{} fields", fields.len()),
    }
}

fn shown_text(name: &str, text: &str) -> String {
    let plain = PLAIN_ARGS.contains(&name)
        && text.len() <= 24
        && text
            .bytes()
            .all(|b| b.is_ascii_alphabetic() || matches!(b, b'_' | b'-' | b' '));
    if plain {
        return text.to_string();
    }
    if let Some(address) = shown_url(text) {
        return address;
    }
    if name == "host" && host(text) {
        return text.to_string();
    }
    match text.chars().count() {
        1 => "text, 1 character".into(),
        n => format!("text, {n} characters"),
    }
}

/// A server's name or address, and nothing that only looks a little like it.
fn host(text: &str) -> bool {
    text.len() <= 80
        && text.contains('.')
        && text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-'))
}

/// Of an address the server alone. Its path can hold a code, a key or a
/// token of any form, and its user, password and query too.
fn shown_url(text: &str) -> Option<String> {
    let url = url::Url::parse(text).ok()?;
    if !matches!(url.scheme(), "http" | "https" | "ws" | "wss") {
        return None;
    }
    let port = url.port().map(|p| format!(":{p}")).unwrap_or_default();
    let bare = url.path() == "/" && url.query().is_none() && url.fragment().is_none();
    let rest = if bare { "/" } else { "/..." };
    Some(cut(&format!(
        "{}://{}{port}{rest}",
        url.scheme(),
        url.host_str()?
    )))
}

fn cut(text: &str) -> String {
    if text.chars().count() <= MAX_VALUE {
        return text.to_string();
    }
    let mut out: String = text.chars().take(MAX_VALUE).collect();
    out.push_str("...");
    out
}

/// The names of the tools that only read, for a connection that may look
/// and not act.
pub fn read_only_tools() -> &'static BTreeSet<String> {
    static READ_ONLY: LazyLock<BTreeSet<String>> = LazyLock::new(|| {
        let reads = |s: &&ToolSpec| s.hints.is_some_and(|h| h.read_only && !h.open_world);
        let names = tools().iter().filter(reads);
        names.map(|s| s.name.clone()).collect()
    });
    &READ_ONLY
}

/// Every tool there is, made once: a page asks for them on each frame.
pub fn tools() -> &'static [ToolSpec] {
    static TOOLS: LazyLock<Vec<ToolSpec>> = LazyLock::new(catalog::specs);
    &TOOLS
}

#[cfg(test)]
#[path = "agent_access_tests.rs"]
mod tests;
