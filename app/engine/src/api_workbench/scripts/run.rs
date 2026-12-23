//! Running a script on a thread of its own, so that one that never ends
//! holds up its run for a few seconds and nothing else.

use super::{
    Effect, NoSending, ScriptEngine, ScriptErr, ScriptInput, ScriptOutcome, ScriptPort,
    ScriptReply, ScriptRequest, quickjs::QuickJs,
};
use crate::api_workbench::Vars;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, SyncSender, channel, sync_channel};
use std::time::{Duration, Instant};
use webprobe_support::util;

/// How long a script may run.
pub const DEFAULT_TIME: Duration = Duration::from_secs(5);
/// The same while an expired credential is refreshed: the scanner's other
/// requests wait for that.
pub const REFRESH_TIME: Duration = Duration::from_secs(2);
/// How much longer an engine gets to end a script before it is given up on.
const GRACE: Duration = Duration::from_secs(1);
/// Threads given up on before no further script is started.
const MAX_GIVEN_UP: usize = 2;

static WATCH: Watch = Watch::new();

/// Counts the script threads that were given up on and still run. A thread
/// cannot be killed, so this is what keeps them from piling up.
pub(super) struct Watch {
    given_up: AtomicUsize,
}

impl Watch {
    pub(super) const fn new() -> Watch {
        Watch {
            given_up: AtomicUsize::new(0),
        }
    }

    pub(super) fn given_up(&self) -> usize {
        self.given_up.load(Ordering::SeqCst)
    }
}

const RUNNING: u8 = 0;
const ENDED: u8 = 1;
const GIVEN_UP: u8 = 2;

/// Held by the script's thread: takes it off the count when it ends,
/// however it ends.
struct OnThread {
    state: Arc<AtomicU8>,
    watch: &'static Watch,
}

impl Drop for OnThread {
    fn drop(&mut self) {
        if self.state.swap(ENDED, Ordering::SeqCst) == GIVEN_UP {
            self.watch.given_up.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

/// What the script's thread tells the caller's.
enum Said {
    Send(ScriptRequest, SyncSender<ScriptReply>),
    Done(ScriptOutcome),
}

/// The port as the script's thread has it: each request goes to the
/// caller's thread, which sends it.
struct Remote(Sender<Said>);

impl ScriptPort for Remote {
    fn send(&mut self, request: ScriptRequest) -> ScriptReply {
        let over = || ScriptErr::from("the run has ended");
        let (reply, answer) = sync_channel(1);
        self.0
            .send(Said::Send(request, reply))
            .map_err(|_| over())?;
        answer.recv().map_err(|_| over())?
    }
}

/// Run one script and do what it did to `vars` and, before the request is
/// sent, to `request`.
pub fn run_script(
    script: &str,
    vars: &mut Vars,
    request: &mut Vec<u8>,
    response: Option<Arc<[u8]>>,
    time: Duration,
) -> ScriptOutcome {
    let input = ScriptInput {
        vars: vars.clone(),
        request: request.clone(),
        response,
        time,
    };
    let out = run_on(Arc::new(QuickJs), &WATCH, script, input, &mut NoSending);
    for effect in &out.effects {
        Effect::apply(effect, vars, request);
    }
    out
}

/// Run `script` on a new thread and wait for it, within its time.
pub(super) fn run_on(
    engine: Arc<dyn ScriptEngine>,
    watch: &'static Watch,
    script: &str,
    input: ScriptInput,
    port: &mut dyn ScriptPort,
) -> ScriptOutcome {
    if watch.given_up() >= MAX_GIVEN_UP {
        return ScriptOutcome::ended(format!(
            "not run: {MAX_GIVEN_UP} earlier scripts could not be stopped and still run in the \
             background. Correct the scripts reported as left running, then wait for them to end \
             or restart WebProbe"
        ));
    }
    let time = input.time;
    let state = Arc::new(AtomicU8::new(RUNNING));
    let (tell, told) = channel();
    let on_thread = OnThread {
        state: state.clone(),
        watch,
    };
    let script = script.to_string();
    let started = util::try_spawn_named("script", move || {
        let _on_thread = on_thread;
        let out = engine.run(&script, input, &mut Remote(tell.clone()));
        // The caller may have stopped waiting.
        let _ = tell.send(Said::Done(out));
    });
    if let Err(e) = started {
        return ScriptOutcome::ended(format!("not run: no thread for it: {e}"));
    }
    match wait(&told, time + GRACE, port) {
        Ok(out) => out,
        Err(RecvTimeoutError::Disconnected) => {
            ScriptOutcome::ended("the script engine failed on this script")
        }
        Err(RecvTimeoutError::Timeout) => {
            watch.given_up.fetch_add(1, Ordering::SeqCst);
            if state.swap(GIVEN_UP, Ordering::SeqCst) == ENDED {
                // It ended just now after all.
                watch.given_up.fetch_sub(1, Ordering::SeqCst);
            }
            ScriptOutcome::ended(format!(
                "left running: it did not end within {} s and could not be stopped. What it did \
                 is not used. Make its loops or the text they work on shorter",
                time.as_secs_f32()
            ))
        }
    }
}

/// Wait for the script's outcome, sending the requests it asks for. The time
/// those take is not the script's.
fn wait(
    told: &Receiver<Said>,
    mut left: Duration,
    port: &mut dyn ScriptPort,
) -> Result<ScriptOutcome, RecvTimeoutError> {
    loop {
        let from = Instant::now();
        match told.recv_timeout(left)? {
            Said::Done(out) => return Ok(out),
            Said::Send(request, reply) => {
                left = left.saturating_sub(from.elapsed());
                // The script's thread may have ended meanwhile.
                let _ = reply.send(port.send(request));
            }
        }
    }
}
