//! What a scripted attack (ledger NX-19) is to the engine: something that
//! queues requests and is shown each answer.
//!
//! The engine runs no script itself. The sandbox that does (WebAssembly, in
//! `webprobe-wasmext`) registers here at start-up, because it is a layer above
//! this crate. A script only ever hands back [`Actions`]; the run applies them
//! under its own ceilings, so there is nothing a script could raise.

use std::sync::{Arc, OnceLock};

/// Why a script could not start, or why it was ended.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ScriptError {
    #[error("this build has no script sandbox (it was built without wasm-ext)")]
    NoSandbox,
    #[error("the script cannot be used: {0}")]
    Load(String),
    #[error("the script was stopped: {0}")]
    Trap(String),
}

/// One answer as a script sees it.
#[derive(Clone, Debug, Default)]
pub struct Reply {
    pub number: usize,
    /// The payload it was queued with; empty for a whole request.
    pub payload: String,
    /// 0 when no answer came.
    pub status: u16,
    pub length: usize,
    pub ms: u64,
    pub different: bool,
    /// The gate it was released from, 0 for none.
    pub gate: u32,
    pub response: Arc<[u8]>,
}

/// Something a script asks for. Gate 0 is no gate: the request goes as soon as
/// its turn comes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Order {
    /// The run's request with this payload in every position.
    Payload { payload: String, gate: u32 },
    /// A whole request to the run's target.
    Request { raw: Vec<u8>, gate: u32 },
    /// Send what the gate holds, together.
    Release { gate: u32 },
}

/// What a script asked for in one call.
#[derive(Clone, Debug, Default)]
pub struct Actions {
    pub orders: Vec<Order>,
    /// List the answer it was shown.
    pub keep: bool,
    /// End the run: what is queued is not sent.
    pub stop: bool,
    pub log: Vec<String>,
}

/// A loaded script. `room` is how many more requests the run will take.
pub trait Script: Send {
    fn start(&mut self, room: usize) -> Result<Actions, ScriptError>;
    fn response(&mut self, reply: &Reply, room: usize) -> Result<Actions, ScriptError>;
}

/// An example that comes with WebProbe.
#[derive(Clone, Copy, Debug)]
pub struct Example {
    /// The name a tool or the command line asks for it by.
    pub key: &'static str,
    pub label: &'static str,
    pub source: &'static str,
}

/// Loads a script from its source with the word list it may read.
pub type Load = fn(source: &[u8], words: Vec<String>) -> Result<Box<dyn Script>, ScriptError>;

/// The sandbox that loads scripts.
pub struct Runtime {
    pub load: Load,
    pub examples: &'static [Example],
}

static RUNTIME: OnceLock<Runtime> = OnceLock::new();

/// Set the sandbox, once at start-up. The first registration stays.
pub fn register(runtime: Runtime) {
    let _ = RUNTIME.set(runtime);
}

/// Load a script: WebAssembly text or a compiled module. `words` is the list
/// it can queue from.
pub fn load(source: &[u8], words: Vec<String>) -> Result<Box<dyn Script>, ScriptError> {
    let runtime = RUNTIME.get().ok_or(ScriptError::NoSandbox)?;
    (runtime.load)(source, words)
}

/// The examples; empty in a build without the sandbox.
pub fn examples() -> &'static [Example] {
    match RUNTIME.get() {
        Some(runtime) => runtime.examples,
        None => &[],
    }
}

/// The example called `key`.
pub fn example(key: &str) -> Option<&'static Example> {
    examples().iter().find(|e| e.key == key)
}
