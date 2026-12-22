//! Scripted attacks (ledger NX-19): a guest module that queues requests and is
//! called back with each answer.
//!
//! **Why this sandbox.** The other script host here, Bambda, compiles Java and
//! starts a JVM for each batch with the user's file and network access: it can
//! neither be called once an answer nor be confined. A wasmtime store can: it
//! has fuel for its CPU time, an epoch deadline for its wall time, a memory
//! limit, and no import but the ones linked below. No WASI is linked, so there
//! is no file, network, clock or environment to reach.
//!
//! One store lives as long as the run, because a script needs to remember what
//! it has seen. Fuel and deadline are set afresh for each callback; after a
//! trap the script is never called again.
//!
//! The guest cannot send. It hands back orders, and the engine applies them
//! under its own ceilings.
//!
//! # The interface
//!
//! The module exports `memory`, `start()` and `response() -> i32` (1 to list
//! the answer, 0 to leave it out). It imports what it needs of
//! `webprobe.attack.v1`; text is passed as an address and a length:
//!
//! | import | |
//! |---|---|
//! | `word_count() -> n` | the words of the run's list |
//! | `word_read(i, ptr, cap) -> len` | copy a word; -1 when there is none |
//! | `queue_word(i, gate) -> ok` | the request with word `i` |
//! | `queue(ptr, len, gate) -> ok` | the request with any payload |
//! | `queue_request(ptr, len, gate) -> ok` | a whole request to the same target |
//! | `release(gate)` | send what the gate holds, together |
//! | `room() -> n` | requests the run still takes |
//! | `stop()` | end the run |
//! | `log(ptr, len)` | a line for the user |
//! | `reply_number`, `reply_status`, `reply_length`, `reply_ms`, `reply_different`, `reply_gate` | the answer; status 0 when none came |
//! | `payload_read(ptr, cap) -> len` | the payload it was queued with |
//! | `response_len() -> n` | bytes of the answer the script can read |
//! | `response_read(offset, ptr, len) -> n` | copy a part of it; -1 when out of range |
//! | `response_contains(ptr, len) -> 0/1` | whether it holds a text |
//!
//! `gate` is 0 for a request that goes as soon as its turn comes, or a number
//! of the script's choice. `ok` is 0 when the run takes no more requests.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use wasmtime::{Caller, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder, TypedFunc};

use crate::engine::new_engine;
use crate::host::{EPOCH_TICK, start_epoch_thread};

/// The module name of the imports, versioned like the extension surface.
pub const ATTACK_MODULE: &str = "webprobe.attack.v1";
/// Largest script source or module.
pub const MAX_SOURCE: usize = 1024 * 1024;
/// Linear memory of a script.
pub const MAX_MEMORY: usize = 16 * 1024 * 1024;
/// Fuel of one callback, as for one extension check.
pub const CALLBACK_FUEL: u64 = 50_000_000;
/// Wall time of one callback: Cancel must take effect within a second.
pub const CALLBACK_DEADLINE: Duration = Duration::from_millis(500);
/// Bytes of an answer a script can read.
pub const MAX_RESPONSE: usize = 1024 * 1024;
/// Longest payload.
pub const MAX_PAYLOAD: usize = 64 * 1024;
/// Longest whole request.
pub const MAX_REQUEST: usize = 256 * 1024;
/// Bytes one callback may queue.
const MAX_ORDER_BYTES: usize = 16 * 1024 * 1024;
/// Longest text `response_contains` looks for.
const MAX_NEEDLE: usize = 256;
const MAX_LOG_LINES: usize = 50;
const MAX_LOG_LINE: usize = 1024;

/// The examples: key, label, source.
pub const EXAMPLES: [(&str, &str, &str); 3] = [
    (
        "word-list",
        "Word list: list what differs",
        include_str!("../examples/attacks/word-list.wat"),
    ),
    (
        "race",
        "Race: 20 copies through one gate",
        include_str!("../examples/attacks/race.wat"),
    ),
    (
        "follow-up",
        "Follow-up: a second request after a hit",
        include_str!("../examples/attacks/follow-up.wat"),
    ),
];

/// Something the script asks the engine for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Order {
    Payload { payload: String, gate: u32 },
    Request { raw: Vec<u8>, gate: u32 },
    Release { gate: u32 },
}

/// The answer a callback is about.
#[derive(Clone, Debug, Default)]
pub struct Reply {
    pub number: usize,
    pub payload: String,
    pub status: u16,
    pub length: usize,
    pub ms: u64,
    pub different: bool,
    pub gate: u32,
    pub response: Arc<[u8]>,
}

/// What one callback asked for.
#[derive(Clone, Debug, Default)]
pub struct Actions {
    pub orders: Vec<Order>,
    pub keep: bool,
    pub stop: bool,
    pub log: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum AttackError {
    #[error("the script is larger than 1 MiB")]
    TooLarge,
    /// The text does not parse; the message has the line.
    #[error("{0}")]
    Text(String),
    #[error("{0}")]
    Module(String),
    #[error("it exports no {0}")]
    Export(&'static str),
    #[error("{0}")]
    Trap(String),
}

struct State {
    limits: StoreLimits,
    words: Vec<String>,
    reply: Reply,
    room: usize,
    bytes: usize,
    actions: Actions,
}

impl State {
    /// Whether one more request of `bytes` bytes may be queued.
    fn admits(&mut self, bytes: usize) -> bool {
        if self.room == 0 || self.bytes + bytes > MAX_ORDER_BYTES {
            return false;
        }
        self.room -= 1;
        self.bytes += bytes;
        true
    }
}

/// Counts the engine's epochs until dropped.
struct Ticker {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Ticker {
    fn start(engine: &Engine) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        Ticker {
            thread: Some(start_epoch_thread(engine, stop.clone())),
            stop,
        }
    }
}

impl Drop for Ticker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

type Guest<'a> = Caller<'a, State>;
type Trap = wasmtime::Error;

/// Take the fuel of host work that grows with `bytes`: a guest must not get
/// unmetered time by asking the host to copy or search for it.
fn charge(caller: &mut Guest<'_>, bytes: usize) -> Result<(), Trap> {
    let left = caller.get_fuel()?;
    match left.checked_sub(bytes as u64) {
        Some(rest) => caller.set_fuel(rest),
        None => Err(Trap::msg("out of fuel: one callback did too much work")),
    }
}

/// `len` bytes of guest memory, `max` at most. The length is checked before
/// anything is allocated for it.
fn read(caller: &mut Guest<'_>, ptr: i32, len: i32, max: usize) -> Result<Vec<u8>, Trap> {
    let len = usize::try_from(len).map_err(|_| Trap::msg("a negative length"))?;
    if len > max {
        return Err(Trap::msg("a text longer than the interface takes"));
    }
    charge(caller, len)?;
    let memory = memory(caller)?;
    let mut bytes = vec![0u8; len];
    memory
        .read(&*caller, ptr as u32 as usize, &mut bytes)
        .map_err(|_| Trap::msg("an address outside the memory"))?;
    Ok(bytes)
}

fn write(caller: &mut Guest<'_>, ptr: i32, bytes: &[u8]) -> Result<i32, Trap> {
    charge(caller, bytes.len())?;
    let memory = memory(caller)?;
    memory
        .write(&mut *caller, ptr as u32 as usize, bytes)
        .map_err(|_| Trap::msg("an address outside the memory"))?;
    Ok(bytes.len() as i32)
}

fn memory(caller: &mut Guest<'_>) -> Result<wasmtime::Memory, Trap> {
    caller
        .get_export("memory")
        .and_then(|export| export.into_memory())
        .ok_or_else(|| Trap::msg("the script exports no memory"))
}

/// The first `cap` bytes of a text, copied to the guest.
fn write_text(caller: &mut Guest<'_>, text: &str, ptr: i32, cap: i32) -> Result<i32, Trap> {
    let cap = usize::try_from(cap).unwrap_or(0);
    write(caller, ptr, &text.as_bytes()[..text.len().min(cap)])
}

fn small(n: usize) -> i32 {
    i32::try_from(n).unwrap_or(i32::MAX)
}

/// The import list: everything a script can do.
fn link(linker: &mut Linker<State>) -> Result<(), Trap> {
    let m = ATTACK_MODULE;
    linker.func_wrap(m, "word_count", |c: Guest<'_>| -> i32 {
        small(c.data().words.len())
    })?;
    linker.func_wrap(
        m,
        "word_read",
        |mut c: Guest<'_>, i: i32, ptr: i32, cap: i32| -> Result<i32, Trap> {
            let Some(word) = c.data().words.get(i as u32 as usize).cloned() else {
                return Ok(-1);
            };
            write_text(&mut c, &word, ptr, cap)
        },
    )?;
    linker.func_wrap(
        m,
        "queue_word",
        |mut c: Guest<'_>, i: i32, gate: i32| -> Result<i32, Trap> {
            let Some(payload) = c.data().words.get(i as u32 as usize).cloned() else {
                return Ok(0);
            };
            charge(&mut c, payload.len())?;
            let state = c.data_mut();
            if !state.admits(payload.len()) {
                return Ok(0);
            }
            let gate = gate as u32;
            state.actions.orders.push(Order::Payload { payload, gate });
            Ok(1)
        },
    )?;
    linker.func_wrap(
        m,
        "queue",
        |mut c: Guest<'_>, ptr: i32, len: i32, gate: i32| -> Result<i32, Trap> {
            let bytes = read(&mut c, ptr, len, MAX_PAYLOAD)?;
            let payload = String::from_utf8(bytes)
                .map_err(|_| Trap::msg("a payload that is not UTF-8 text"))?;
            let state = c.data_mut();
            if !state.admits(payload.len()) {
                return Ok(0);
            }
            let gate = gate as u32;
            state.actions.orders.push(Order::Payload { payload, gate });
            Ok(1)
        },
    )?;
    linker.func_wrap(
        m,
        "queue_request",
        |mut c: Guest<'_>, ptr: i32, len: i32, gate: i32| -> Result<i32, Trap> {
            let raw = read(&mut c, ptr, len, MAX_REQUEST)?;
            let state = c.data_mut();
            if !state.admits(raw.len()) {
                return Ok(0);
            }
            let gate = gate as u32;
            state.actions.orders.push(Order::Request { raw, gate });
            Ok(1)
        },
    )?;
    linker.func_wrap(
        m,
        "release",
        |mut c: Guest<'_>, gate: i32| -> Result<(), Trap> {
            // Not counted by `admits`, so it is paid for in fuel.
            charge(&mut c, 1024)?;
            let gate = gate as u32;
            c.data_mut().actions.orders.push(Order::Release { gate });
            Ok(())
        },
    )?;
    linker.func_wrap(m, "room", |c: Guest<'_>| -> i32 { small(c.data().room) })?;
    linker.func_wrap(m, "stop", |mut c: Guest<'_>| {
        c.data_mut().actions.stop = true;
    })?;
    linker.func_wrap(
        m,
        "log",
        |mut c: Guest<'_>, ptr: i32, len: i32| -> Result<(), Trap> {
            let bytes = read(&mut c, ptr, len.min(MAX_LOG_LINE as i32), MAX_LOG_LINE)?;
            let log = &mut c.data_mut().actions.log;
            if log.len() < MAX_LOG_LINES {
                log.push(String::from_utf8_lossy(&bytes).into_owned());
            }
            Ok(())
        },
    )?;
    linker.func_wrap(m, "reply_number", |c: Guest<'_>| -> i32 {
        small(c.data().reply.number)
    })?;
    linker.func_wrap(m, "reply_status", |c: Guest<'_>| -> i32 {
        i32::from(c.data().reply.status)
    })?;
    linker.func_wrap(m, "reply_length", |c: Guest<'_>| -> i32 {
        small(c.data().reply.length)
    })?;
    linker.func_wrap(m, "reply_ms", |c: Guest<'_>| -> i32 {
        i32::try_from(c.data().reply.ms).unwrap_or(i32::MAX)
    })?;
    linker.func_wrap(m, "reply_different", |c: Guest<'_>| -> i32 {
        i32::from(c.data().reply.different)
    })?;
    linker.func_wrap(m, "reply_gate", |c: Guest<'_>| -> i32 {
        c.data().reply.gate as i32
    })?;
    linker.func_wrap(
        m,
        "payload_read",
        |mut c: Guest<'_>, ptr: i32, cap: i32| -> Result<i32, Trap> {
            let payload = c.data().reply.payload.clone();
            write_text(&mut c, &payload, ptr, cap)
        },
    )?;
    linker.func_wrap(m, "response_len", |c: Guest<'_>| -> i32 {
        small(c.data().reply.response.len())
    })?;
    linker.func_wrap(
        m,
        "response_read",
        |mut c: Guest<'_>, offset: i32, ptr: i32, len: i32| -> Result<i32, Trap> {
            let response = c.data().reply.response.clone();
            let (Ok(offset), Ok(len)) = (usize::try_from(offset), usize::try_from(len)) else {
                return Ok(-1);
            };
            let Some(rest) = response.get(offset..) else {
                return Ok(-1);
            };
            write(&mut c, ptr, &rest[..rest.len().min(len)])
        },
    )?;
    linker.func_wrap(
        m,
        "response_contains",
        |mut c: Guest<'_>, ptr: i32, len: i32| -> Result<i32, Trap> {
            let needle = read(&mut c, ptr, len, MAX_NEEDLE)?;
            let response = c.data().reply.response.clone();
            // The search below compares up to the whole text at each place.
            charge(&mut c, response.len() * (1 + needle.len() / 16))?;
            let found = needle.is_empty() || response.windows(needle.len()).any(|w| w == needle);
            Ok(i32::from(found))
        },
    )?;
    Ok(())
}

/// The cause of a failed call, without wasmtime's backtrace around it.
fn cause(error: &Trap) -> String {
    error
        .chain()
        .last()
        .map_or_else(|| error.to_string(), |root| root.to_string())
}

/// A loaded attack script.
pub struct AttackScript {
    store: Store<State>,
    start: TypedFunc<(), ()>,
    response: TypedFunc<(), i32>,
    /// Set by a trap: the guest's state cannot be trusted any more.
    dead: bool,
    _ticker: Ticker,
}

impl AttackScript {
    /// Compile `source`, WebAssembly text or a compiled module, and check its
    /// imports and exports. No function of it runs but its start section, if
    /// it has one, under the limits of a callback.
    pub fn load(source: &[u8], words: Vec<String>) -> Result<Self, AttackError> {
        if source.len() > MAX_SOURCE {
            return Err(AttackError::TooLarge);
        }
        let binary = wat::parse_bytes(source).map_err(|e| AttackError::Text(e.to_string()))?;
        let engine = new_engine();
        let module = Module::new(&engine, &binary).map_err(|e| AttackError::Module(cause(&e)))?;
        let mut store = Store::new(
            &engine,
            State {
                limits: StoreLimitsBuilder::new()
                    .memory_size(MAX_MEMORY)
                    .table_elements(10_000)
                    .instances(1)
                    .memories(1)
                    .tables(1)
                    .build(),
                words,
                reply: Reply::default(),
                room: 0,
                bytes: 0,
                actions: Actions::default(),
            },
        );
        store.limiter(|state| &mut state.limits);
        store.epoch_deadline_trap();
        // Before the start section can run.
        let ticker = Ticker::start(&engine);
        refuel(&mut store)?;
        let mut linker = Linker::new(&engine);
        link(&mut linker).map_err(|e| AttackError::Module(cause(&e)))?;
        let instance = linker
            .instantiate(&mut store, &module)
            .map_err(|e| AttackError::Module(cause(&e)))?;
        if instance.get_memory(&mut store, "memory").is_none() {
            return Err(AttackError::Export("memory"));
        }
        let start = instance
            .get_typed_func::<(), ()>(&mut store, "start")
            .map_err(|_| AttackError::Export("start function without arguments"))?;
        let response = instance
            .get_typed_func::<(), i32>(&mut store, "response")
            .map_err(|_| AttackError::Export("response function that returns an i32"))?;
        Ok(AttackScript {
            store,
            start,
            response,
            dead: false,
            _ticker: ticker,
        })
    }

    /// Call `start`. `room` is how many requests the run takes.
    pub fn start(&mut self, room: usize) -> Result<Actions, AttackError> {
        let start = self.start.clone();
        self.call(Reply::default(), room, |store| {
            start.call(store, ()).map(|()| true)
        })
    }

    /// Call `response` with an answer.
    pub fn response(&mut self, mut reply: Reply, room: usize) -> Result<Actions, AttackError> {
        if reply.response.len() > MAX_RESPONSE {
            reply.response = reply.response[..MAX_RESPONSE].into();
        }
        let response = self.response.clone();
        self.call(reply, room, |store| {
            response.call(store, ()).map(|keep| keep != 0)
        })
    }

    fn call(
        &mut self,
        reply: Reply,
        room: usize,
        run: impl FnOnce(&mut Store<State>) -> Result<bool, Trap>,
    ) -> Result<Actions, AttackError> {
        if self.dead {
            return Err(AttackError::Trap("it already failed".into()));
        }
        let state = self.store.data_mut();
        state.reply = reply;
        state.room = room;
        state.bytes = 0;
        state.actions = Actions::default();
        refuel(&mut self.store)?;
        match run(&mut self.store) {
            Ok(keep) => {
                let mut actions = std::mem::take(&mut self.store.data_mut().actions);
                actions.keep = keep;
                Ok(actions)
            }
            Err(e) => {
                self.dead = true;
                Err(AttackError::Trap(cause(&e)))
            }
        }
    }
}

/// A callback's worth of fuel and time.
fn refuel(store: &mut Store<State>) -> Result<(), AttackError> {
    store
        .set_fuel(CALLBACK_FUEL)
        .map_err(|e| AttackError::Module(e.to_string()))?;
    store.set_epoch_deadline((CALLBACK_DEADLINE.as_millis() / EPOCH_TICK.as_millis()) as u64);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(list: &[&str]) -> Vec<String> {
        list.iter().map(|w| w.to_string()).collect()
    }

    fn example(key: &str, list: &[&str]) -> AttackScript {
        let (_, _, source) = EXAMPLES.iter().find(|e| e.0 == key).unwrap();
        AttackScript::load(source.as_bytes(), words(list)).unwrap()
    }

    fn payload(payload: &str, gate: u32) -> Order {
        Order::Payload {
            payload: payload.into(),
            gate,
        }
    }

    /// A module whose `response` has this body.
    fn script(imports: &str, body: &str) -> AttackScript {
        let text = format!(
            r#"(module {imports} (memory (export "memory") 1) (data (i32.const 0) "found")
                (func (export "start"))
                (func (export "response") (result i32) {body}))"#
        );
        AttackScript::load(text.as_bytes(), Vec::new()).unwrap()
    }

    #[test]
    fn the_word_list_example_queues_every_word_and_lists_what_differs() {
        let mut s = example("word-list", &["a", "b"]);
        let orders = s.start(10).unwrap().orders;
        assert_eq!(orders, [payload("a", 0), payload("b", 0)]);
        for different in [true, false] {
            let reply = Reply {
                different,
                ..Reply::default()
            };
            assert_eq!(s.response(reply, 10).unwrap().keep, different);
        }
        // Without room for all of them it queues what fits.
        assert_eq!(
            example("word-list", &["a", "b"])
                .start(1)
                .unwrap()
                .orders
                .len(),
            1
        );
    }

    #[test]
    fn the_race_example_holds_twenty_copies_and_releases_them_once() {
        for (list, word) in [(&["code"][..], "code"), (&[][..], "")] {
            let orders = example("race", list).start(100).unwrap().orders;
            assert_eq!(orders.len(), 21);
            assert!(orders[..20].iter().all(|o| *o == payload(word, 1)));
            assert_eq!(orders[20], Order::Release { gate: 1 });
        }
    }

    #[test]
    fn the_follow_up_example_asks_again_once_after_a_hit() {
        let mut s = example("follow-up", &["admin"]);
        s.start(10).unwrap();
        let reply = |payload: &str, status| Reply {
            payload: payload.into(),
            status,
            ..Reply::default()
        };
        let miss = s.response(reply("admin", 404), 9).unwrap();
        assert!(!miss.keep && miss.orders.is_empty());
        let hit = s.response(reply("admin", 200), 9).unwrap();
        assert!(hit.keep);
        assert_eq!(hit.orders, [payload("admin.bak", 0)]);
        let again = s.response(reply("admin.bak", 200), 8).unwrap();
        assert!(again.keep && again.orders.is_empty());
        // A payload shorter than the suffix is no follow-up either.
        assert_eq!(
            s.response(reply("a", 200), 8).unwrap().orders,
            [payload("a.bak", 0)]
        );
    }

    #[test]
    fn an_endless_callback_is_stopped_and_the_script_is_not_called_again() {
        let mut s = script("", "(loop $l (br $l)) (i32.const 1)");
        let from = std::time::Instant::now();
        assert!(s.response(Reply::default(), 1).is_err());
        assert!(from.elapsed() < Duration::from_secs(5));
        assert!(s.response(Reply::default(), 1).is_err());
    }

    #[test]
    fn host_work_is_paid_for_by_the_callback() {
        let mut s = script(
            r#"(import "webprobe.attack.v1" "response_contains" (func $c (param i32 i32) (result i32)))"#,
            "(loop $l (drop (call $c (i32.const 0) (i32.const 5))) (br $l)) (i32.const 1)",
        );
        let reply = Reply {
            response: vec![b'a'; MAX_RESPONSE].into(),
            ..Reply::default()
        };
        let from = std::time::Instant::now();
        assert!(s.response(reply, 1).is_err());
        assert!(from.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn a_text_in_the_answer_is_found() {
        let mut s = script(
            r#"(import "webprobe.attack.v1" "response_contains" (func $c (param i32 i32) (result i32)))"#,
            "(call $c (i32.const 0) (i32.const 5))",
        );
        for (body, keep) in [("it was found here", true), ("nothing", false)] {
            let reply = Reply {
                response: body.as_bytes().into(),
                ..Reply::default()
            };
            assert_eq!(s.response(reply, 1).unwrap().keep, keep, "{body}");
        }
    }

    #[test]
    fn memory_cannot_grow_past_the_limit() {
        // 16 MiB is 256 pages: growing by 256 more than the first is refused.
        let mut s = script("", "(memory.grow (i32.const 256)) (i32.const -1) (i32.eq)");
        assert!(s.response(Reply::default(), 1).unwrap().keep);
    }

    #[test]
    fn a_script_cannot_import_anything_else_or_read_outside_its_memory() {
        let wasi = r#"(module
            (import "wasi_snapshot_preview1" "fd_write" (func (param i32 i32 i32 i32) (result i32)))
            (memory (export "memory") 1)
            (func (export "start"))
            (func (export "response") (result i32) (i32.const 1)))"#;
        assert!(AttackScript::load(wasi.as_bytes(), Vec::new()).is_err());
        let mut s = script(
            r#"(import "webprobe.attack.v1" "queue" (func $q (param i32 i32 i32) (result i32)))"#,
            "(call $q (i32.const 65530) (i32.const 100) (i32.const 0))",
        );
        assert!(s.response(Reply::default(), 1).is_err());
        assert!(AttackScript::load(b"(module", Vec::new()).is_err());
        assert!(AttackScript::load(b"(module)", Vec::new()).is_err());
    }
}
