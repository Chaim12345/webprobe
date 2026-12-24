//! The JavaScript engine: QuickJS, in a fresh runtime for each script, so
//! that its limits and whatever it leaves behind are that script's alone.
//!
//! A script gets the language and what `prelude.js` defines, and nothing
//! else: no module loader, file, network, process or timer exists in the
//! context. The prelude reaches WebProbe through one function, which it keeps
//! to itself: see [`Host`].

use super::host::Host;
use super::send::reply_json;
use super::{ScriptEngine, ScriptInput, ScriptOutcome, ScriptPort, ScriptRules};
use rquickjs::context::EvalOptions;
use rquickjs::convert::Coerced;
use rquickjs::promise::{MaybePromise, PromiseState};
use rquickjs::{CatchResultExt, CaughtError, Context, Ctx, Function, Object, Runtime, Value, qjs};
use serde_json::Value as Json;
use std::cell::{Cell, RefCell};
use std::mem::MaybeUninit;
use std::rc::Rc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

const PRELUDE: &str = include_str!("prelude.js");
/// Memory of one script. Not kept by rquickjs with its `rust-alloc` or
/// `allocator` feature, which must stay off.
const MEMORY: usize = 64 << 20;
/// The shortest time between two looks at the memory in use.
const LOOK_EVERY: Duration = Duration::from_millis(20);
/// Well under the 2 MiB a thread has.
const STACK: usize = 512 << 10;

pub(super) struct QuickJs;

impl ScriptEngine for QuickJs {
    fn run(&self, script: &str, input: ScriptInput, port: &mut dyn ScriptPort) -> ScriptOutcome {
        let clock = Clock::new(&input.rules);
        if clock.is_over() {
            // The run was stopped before this script's turn.
            return ScriptOutcome {
                ended: clock.reason(),
                ..ScriptOutcome::default()
            };
        }
        start(script, input, clock, MEMORY, port)
    }
}

/// Run the script under a clock that is already going. `engine_limit` is the
/// memory at which the engine itself refuses more; 0 leaves that to the
/// [`Gauge`] alone.
pub(super) fn start(
    script: &str,
    input: ScriptInput,
    clock: Clock,
    engine_limit: usize,
    port: &mut dyn ScriptPort,
) -> ScriptOutcome {
    let clock = Rc::new(clock);
    let host = Rc::new(RefCell::new(Host::new(input)));
    let ended = run(script, &host, &clock, engine_limit, port).unwrap_or_else(|e| {
        // The clock can run out while the prelude is still being read.
        clock
            .reason()
            .or_else(|| Some(format!("the script engine could not start: {e}")))
    });
    host.borrow_mut().finish(ended)
}

/// When the script must stop, which the engine asks about while it works.
pub(super) struct Clock {
    rules: ScriptRules,
    until: Cell<Instant>,
    over: Cell<bool>,
}

impl Clock {
    pub(super) fn new(rules: &ScriptRules) -> Clock {
        Clock {
            rules: rules.clone(),
            until: Cell::new(Instant::now() + rules.time),
            over: Cell::new(false),
        }
    }

    /// Why the script had to stop, once the clock has said it must.
    fn reason(&self) -> Option<String> {
        if !self.over.get() {
            return None;
        }
        if self.is_stopped() {
            return Some("stopped with the run".into());
        }
        Some(format!(
            "stopped: it ran longer than {} s. Look for a loop that does not end",
            self.rules.time.as_secs_f32()
        ))
    }

    /// The user stopped the run.
    fn is_stopped(&self) -> bool {
        let stop = self.rules.stop.as_ref();
        stop.is_some_and(|stop| stop.load(Ordering::SeqCst))
    }

    /// Do `work` without its time counting as the script's.
    fn pause<T>(&self, work: impl FnOnce() -> T) -> T {
        let from = Instant::now();
        let out = work();
        self.until.set(self.until.get() + from.elapsed());
        out
    }

    fn is_over(&self) -> bool {
        if self.is_stopped() || Instant::now() >= self.until.get() {
            self.over.set(true);
        }
        self.over.get()
    }
}

/// Watches the memory of a script beside the engine's own limit, which rests
/// on what the platform's allocator says of its blocks.
struct Gauge {
    runtime: *mut qjs::JSRuntime,
    /// The most seen in use.
    peak: Cell<usize>,
    next_look: Cell<Instant>,
    over: Cell<bool>,
}

impl Gauge {
    fn new(context: &Context) -> Gauge {
        Gauge {
            runtime: context.get_runtime_ptr(),
            peak: Cell::new(0),
            next_look: Cell::new(Instant::now() + LOOK_EVERY),
            over: Cell::new(false),
        }
    }

    /// Measure the memory in use. This walks every object the script has.
    fn look(&self) {
        let mut usage = MaybeUninit::<qjs::JSMemoryUsage>::uninit();
        // SAFETY: a gauge is made and used inside `run` only, whose runtime
        // outlives it, and on that runtime's one thread. The call fills in
        // all of `usage`. It only reads, and what it reads are the lists the
        // garbage collector walks, which are whole wherever the engine runs
        // the interrupt handler or has returned to us. `Runtime` has a safe
        // call for this, but it panics while `Context::with` is going on.
        let usage = unsafe {
            qjs::JS_ComputeMemoryUsage(self.runtime, usage.as_mut_ptr());
            usage.assume_init()
        };
        // The allocator's count, or the sizes of the objects themselves.
        let used = usage.malloc_size.max(usage.memory_used_size);
        let used = usize::try_from(used).unwrap_or(0);
        self.peak.set(self.peak.get().max(used));
    }

    /// Look now and then, so that looking takes a tenth of the time at most.
    fn is_over(&self) -> bool {
        let from = Instant::now();
        if !self.over.get() && from >= self.next_look.get() {
            self.look();
            self.over.set(self.peak.get() > MEMORY);
            let took = from.elapsed();
            self.next_look
                .set(Instant::now() + LOOK_EVERY.max(took * 10));
        }
        self.over.get()
    }

    /// So close to the limit that an error may not have had room.
    fn was_nearly_full(&self) -> bool {
        self.peak.get() >= MEMORY / 8 * 7
    }

    /// The script ended for want of memory; `how` that showed, and the
    /// figure, tell a bug report from one platform or another apart.
    fn reason(&self, how: &str) -> String {
        format!(
            "stopped: it needed more than {} MiB of memory ({how}; {:.1} MiB seen in use)",
            MEMORY >> 20,
            self.peak.get() as f64 / f64::from(1 << 20)
        )
    }
}

/// Run the script. The answer is why it ended early, if it did.
fn run(
    script: &str,
    host: &Rc<RefCell<Host>>,
    clock: &Rc<Clock>,
    engine_limit: usize,
    port: &mut dyn ScriptPort,
) -> rquickjs::Result<Option<String>> {
    let runtime = Runtime::new()?;
    runtime.set_memory_limit(engine_limit);
    runtime.set_max_stack_size(STACK);
    let context = Context::full(&runtime)?;
    let gauge = Rc::new(Gauge::new(&context));
    let watched = (clock.clone(), gauge.clone());
    runtime.set_interrupt_handler(Some(Box::new(move || {
        watched.0.is_over() || watched.1.is_over()
    })));
    let rejected = Rc::new(RefCell::new(Vec::new()));
    let kept = rejected.clone();
    runtime.set_host_promise_rejection_tracker(Some(Box::new(move |_, _, reason, handled| {
        let failure = Failure::of(&reason);
        let mut kept = kept.borrow_mut();
        if !handled {
            kept.push(failure);
        } else if let Some(at) = kept.iter().rposition(|f| *f == failure) {
            // Something waits for it after all.
            kept.remove(at);
        }
    })));
    context.with(|ctx| {
        let calls = host.clone();
        let call = Function::new(ctx.clone(), move |op: String, args: String| {
            calls.borrow_mut().call_json(&op, &args)
        })?;
        let prelude: Function = ctx.eval(PRELUDE)?;
        let ends: Object = prelude.call((call,))?;
        let (finish, deliver): (Function, Function) = (ends.get("finish")?, ends.get("deliver")?);
        // Send what the script asked for, one at a time, and hand each answer
        // back: what the script does with it may ask for more.
        let mut send_next = || {
            let (id, request) = host.borrow_mut().next_ask()?;
            let reply = clock.pause(|| port.send(request));
            Some(deliver.call::<_, ()>((id as f64, reply_json(&reply))))
        };
        let failure = run_program(&ctx, script, clock, &gauge, &mut send_next)
            .or_else(|| rejected.borrow_mut().drain(..).next());
        if failure.is_some() {
            // While what the script held is still there to be seen.
            gauge.look();
        }
        // Only fails when the script is already out of time or memory.
        let _ = finish.call::<_, ()>(());
        Ok(failure.and_then(|f| f.report(script, host, clock, &gauge)))
    })
}

/// Run the script and everything it left to do later. `send_next` sends one
/// request it asked for; None when there is none left.
fn run_program(
    ctx: &Ctx<'_>,
    script: &str,
    clock: &Clock,
    gauge: &Gauge,
    send_next: &mut dyn FnMut() -> Option<rquickjs::Result<()>>,
) -> Option<Failure> {
    let mut options = EvalOptions::default();
    // `await` outside a function needs the program to be a promise.
    let waits = script.contains("await");
    options.promise = waits;
    options.strict = false;
    let result = match ctx
        .eval_with_options::<Value, _>(script, options)
        .catch(ctx)
    {
        Ok(value) => MaybePromise::from_value(value),
        Err(e) => return Some(Failure::caught(e)),
    };
    loop {
        // A job that throws ends a drain; the jobs after it still run.
        while !clock.is_over() && !gauge.is_over() && ctx.drain_jobs().is_err() {}
        if clock.over.get() || gauge.over.get() {
            return Some(Failure::default());
        }
        match send_next().map(|delivered| delivered.catch(ctx)) {
            None => break,
            Some(Ok(())) => {}
            // The callback threw.
            Some(Err(e)) => return Some(Failure::caught(e)),
        }
    }
    (waits && matches!(result.state(), PromiseState::Pending))
        .then(|| Failure::new("it waits for something that never happens".into()))
}

/// An error nothing in the script caught.
#[derive(Clone, Debug, Default, PartialEq)]
struct Failure {
    name: String,
    message: String,
    /// The line of the script's top level it came from, from 1.
    line: Option<usize>,
    /// It says nothing: null was thrown, or an error whose message is empty
    /// or cannot be read. The engine does that when it has no memory left to
    /// make its "out of memory" error with; a script can do it too.
    blank: bool,
}

impl Failure {
    fn new(message: String) -> Failure {
        Failure {
            message,
            ..Failure::default()
        }
    }

    fn caught(e: CaughtError<'_>) -> Failure {
        match e {
            CaughtError::Exception(e) => Failure::of(e.as_object().as_value()),
            CaughtError::Value(v) => Failure::of(&v),
            CaughtError::Error(e) => Failure::new(e.to_string()),
        }
    }

    fn of(thrown: &Value<'_>) -> Failure {
        let Some(error) = thrown.as_object().filter(|_| thrown.is_error()) else {
            let said = thrown.get::<Coerced<String>>().map(|s| s.0);
            let said = said.unwrap_or_default();
            let blank = thrown.is_null() || said.is_empty();
            let message = if said.is_empty() {
                "it threw a value with no text".into()
            } else if thrown.is_null() || thrown.is_undefined() {
                format!("it threw {said}")
            } else {
                said
            };
            return Failure {
                message,
                blank,
                ..Failure::default()
            };
        };
        let text = |key: &str| {
            error
                .get::<_, Coerced<String>>(key)
                .map(|s| s.0)
                .unwrap_or_default()
        };
        let message = text("message");
        Failure {
            name: text("name"),
            line: line_of(&text("stack")),
            blank: message.is_empty(),
            message,
        }
    }

    /// Why the script ended, for the user. A failed assertion is written
    /// down as a failed test, named after its line, and is no other reason.
    fn report(
        self,
        script: &str,
        host: &RefCell<Host>,
        clock: &Clock,
        gauge: &Gauge,
    ) -> Option<String> {
        if clock.over.get() {
            return clock.reason();
        }
        if gauge.over.get() {
            return Some(gauge.reason("found by WebProbe's own check"));
        }
        if self.message == "out of memory" {
            return Some(gauge.reason("the engine refused it more"));
        }
        if self.blank && gauge.was_nearly_full() {
            return Some(gauge.reason("no room was left even for the error"));
        }
        let place = self.line.map(|n| format!("line {n}: ")).unwrap_or_default();
        if self.blank {
            // What the script held may be gone by now, so the memory in use
            // cannot rule the engine out.
            let said = match self.name.as_str() {
                "" => self.message,
                name => format!("{name} with no message"),
            };
            return Some(format!(
                "{place}{said}. The engine also ends a script like this when nothing is left of \
                 its {} MiB of memory",
                MEMORY >> 20
            ));
        }
        match self.name.as_str() {
            "AssertionError" => {
                let mut lines = script.lines().skip(self.line.map_or(usize::MAX, |n| n - 1));
                let name = lines.next().map_or("an assertion", str::trim);
                let name: String = name.trim_end_matches(';').chars().take(60).collect();
                let mut host = host.borrow_mut();
                let why = format!("AssertionError: {}", self.message);
                // At the limit of tests there are failures enough to see.
                if let Ok(at) = host.call("test.start", &[name.into()]) {
                    let _ = host.call("test.end", &[at, "failed".into(), why.into()]);
                }
                if lines.any(|l| !l.trim().is_empty()) {
                    let note = format!("{place}the script ended at this failed assertion");
                    let _ = host.call("note", &[Json::from(note)]);
                }
                None
            }
            // pm.execution.skipRequest() ends the script; the host knows why.
            "SkipRequest" => None,
            // Its message names what is missing.
            "" | "NotOffered" => Some(format!("{place}{}", self.message)),
            name => Some(format!("{place}{name}: {}", self.message)),
        }
    }
}

/// The line an error's stack gives for the script's top level: its frame is
/// the outermost. A script that does not parse has one frame, with no name.
fn line_of(stack: &str) -> Option<usize> {
    let frame = stack
        .lines()
        .rev()
        .find(|l| l.contains("<eval>"))
        .or_else(|| stack.lines().next())?;
    let (_, place) = frame.split_once("eval_script:")?;
    place.split(':').next()?.parse().ok().filter(|n| *n > 0)
}
