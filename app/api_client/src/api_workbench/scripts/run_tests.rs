use super::run::{Watch, run_on};
use super::*;
use std::sync::Mutex;
use std::sync::mpsc::{Receiver, channel};

/// An engine made of a closure.
struct Engine<F>(F);

impl<F> ScriptEngine for Engine<F>
where
    F: Fn(&str, ScriptInput, &mut dyn ScriptPort) -> ScriptOutcome + Send + Sync,
{
    fn run(&self, script: &str, input: ScriptInput, port: &mut dyn ScriptPort) -> ScriptOutcome {
        (self.0)(script, input, port)
    }
}

/// Never ends until the other end of its channel is dropped.
fn stuck(held: Receiver<()>) -> Arc<dyn ScriptEngine> {
    let held = Mutex::new(held);
    Arc::new(Engine(
        move |_: &str, _: ScriptInput, _: &mut dyn ScriptPort| {
            let _ = held.lock().unwrap().recv();
            ScriptOutcome::default()
        },
    ))
}

fn quick() -> ScriptInput {
    ScriptInput {
        rules: ScriptRules::within(Duration::from_millis(1)),
        ..ScriptInput::default()
    }
}

#[test]
fn a_script_that_cannot_be_stopped_is_left_and_two_of_them_hold_back_the_next() {
    static WATCH: Watch = Watch::new();
    let mut held = Vec::new();
    for n in 1..=2 {
        let (hold, wait) = channel();
        held.push(hold);
        let out = run_on(stuck(wait), &WATCH, "", quick(), &mut NoSending);
        let why = out.ended.unwrap();
        assert!(why.starts_with("left running"), "{why}");
        assert_eq!(WATCH.given_up(), n);
    }
    let fine: Arc<dyn ScriptEngine> =
        Arc::new(Engine(|_: &str, _: ScriptInput, _: &mut dyn ScriptPort| {
            ScriptOutcome::default()
        }));
    let out = run_on(fine.clone(), &WATCH, "", quick(), &mut NoSending);
    let why = out.ended.unwrap();
    assert!(
        why.starts_with("not run") && why.contains("restart WebProbe"),
        "{why}"
    );

    drop(held);
    let until = std::time::Instant::now() + Duration::from_secs(10);
    while WATCH.given_up() > 0 && std::time::Instant::now() < until {
        std::thread::yield_now();
    }
    let out = run_on(fine, &WATCH, "", quick(), &mut NoSending);
    assert_eq!(out.ended, None, "scripts run again once they have ended");
}

#[test]
fn a_script_runs_off_the_callers_thread_and_its_requests_go_out_on_it() {
    static WATCH: Watch = Watch::new();
    struct Port(Vec<(ScriptRequest, std::thread::ThreadId)>);
    impl ScriptPort for Port {
        fn send(&mut self, request: ScriptRequest) -> ScriptReply {
            self.0.push((request, std::thread::current().id()));
            Ok(Answer::from(&b"answer"[..]))
        }
    }
    let engine = Engine(|script: &str, _: ScriptInput, port: &mut dyn ScriptPort| {
        let reply = port.send(ScriptRequest {
            url: script.to_string(),
            ..ScriptRequest::default()
        });
        ScriptOutcome {
            notes: vec![
                format!("{:?}", std::thread::current().id()),
                String::from_utf8(reply.unwrap().raw.to_vec()).unwrap(),
            ],
            ..ScriptOutcome::default()
        }
    });
    let mut port = Port(Vec::new());
    let input = ScriptInput {
        rules: ScriptRules::within(Duration::from_secs(30)),
        ..ScriptInput::default()
    };
    let out = run_on(
        Arc::new(engine),
        &WATCH,
        "http://api.test/",
        input,
        &mut port,
    );
    let here = std::thread::current().id();
    assert_ne!(out.notes[0], format!("{here:?}"));
    assert_eq!(out.notes[1], "answer");
    assert_eq!(port.0.len(), 1);
    assert_eq!(port.0[0].0.url, "http://api.test/");
    assert_eq!(port.0[0].1, here);
}

#[test]
fn an_engine_that_panics_ends_the_script_and_not_the_run() {
    static WATCH: Watch = Watch::new();
    let engine = Engine(
        |_: &str, _: ScriptInput, _: &mut dyn ScriptPort| -> ScriptOutcome {
            panic!("expected by the test")
        },
    );
    let input = ScriptInput {
        rules: ScriptRules::within(Duration::from_secs(30)),
        ..ScriptInput::default()
    };
    let out = run_on(Arc::new(engine), &WATCH, "", input, &mut NoSending);
    assert_eq!(
        out.ended.as_deref(),
        Some("the script engine failed on this script")
    );
    assert_eq!(WATCH.given_up(), 0);
}
