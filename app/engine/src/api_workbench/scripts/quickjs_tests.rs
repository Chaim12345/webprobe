use super::corpus::{REQUEST, RESPONSE, lines};
use super::quickjs::{Clock, QuickJs, start};
use super::*;
use std::time::Instant;

fn outcome(script: &str, before: bool, time: Duration) -> ScriptOutcome {
    let input = ScriptInput {
        request: REQUEST.to_vec(),
        response: (!before).then(|| RESPONSE.into()),
        rules: ScriptRules::within(time),
        ..ScriptInput::default()
    };
    QuickJs.run(script, input, &mut NoSending)
}

/// What a post-response script leaves, one line for each thing.
fn after(script: &str) -> Vec<String> {
    lines(outcome(script, false, Duration::from_secs(30)))
}

fn before(script: &str) -> Vec<String> {
    lines(outcome(script, true, Duration::from_secs(30)))
}

#[test]
fn a_script_that_does_not_end_is_stopped_and_what_it_did_before_stands() {
    let time = Duration::from_millis(300);
    for endless in [
        "for (;;) {}",
        "try { for (;;) {} } catch (e) { pm.variables.set('caught', 1); }",
        "/(a+)+$/.test('a'.repeat(40) + 'b');",
        "Array.prototype.indexOf.call({length: 2 ** 53 - 1}, 1);",
        "(function again() { Promise.resolve().then(again); })();",
        "(async () => { for (;;) await null; })();",
        "for (;;) { try { pm.variables.set('b', 'x'.repeat(100000)); } catch {} }",
    ] {
        let from = Instant::now();
        let out = outcome(
            &format!("pm.variables.set('a', 1);\n{endless}"),
            false,
            time,
        );
        let took = from.elapsed();
        assert!(took < Duration::from_secs(10), "{endless}: {took:?}");
        let why = out.ended.clone().unwrap_or_default();
        assert!(
            why.starts_with("stopped: it ran longer"),
            "{endless}: {why}"
        );
        let did = lines(out);
        assert_eq!(did[0], "a = 1", "{endless}");
        assert!(!did.iter().any(|l| l.starts_with("caught")), "{endless}");
    }
}

fn stopped_run() -> ScriptRules {
    ScriptRules {
        time: Duration::from_secs(600),
        stop: Some(Arc::new(AtomicBool::new(true))),
        ..ScriptRules::default()
    }
}

#[test]
fn a_script_of_a_stopped_run_does_nothing() {
    let input = ScriptInput {
        rules: stopped_run(),
        ..ScriptInput::default()
    };
    let out = QuickJs.run("pm.variables.set('a', 1);", input, &mut NoSending);
    assert_eq!(out.ended.as_deref(), Some("stopped with the run"));
    assert!(out.effects.is_empty(), "{:?}", out.effects);
}

/// The clock can run out before the script's first line, while the prelude is
/// being read. That is no failure of the engine.
#[test]
fn a_stop_or_a_time_limit_during_the_start_is_named_as_such() {
    for (rules, why) in [
        (stopped_run(), "stopped with the run"),
        (
            ScriptRules::within(Duration::ZERO),
            "stopped: it ran longer than 0 s. Look for a loop that does not end",
        ),
    ] {
        let clock = Clock::new(&rules);
        let out = start(
            "for (;;) {}",
            ScriptInput::default(),
            clock,
            64 << 20,
            &mut NoSending,
        );
        assert_eq!(out.ended.as_deref(), Some(why));
    }
}

/// The stop comes while the script is running.
#[test]
fn stopping_the_run_stops_the_script_in_it() {
    let stop = Arc::new(AtomicBool::new(false));
    /// Stops the run when the script sends, then lets the script go on.
    struct Stopping(Arc<AtomicBool>);
    impl ScriptPort for Stopping {
        fn send(&mut self, _: ScriptRequest) -> ScriptReply {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
            Err("the run is stopping".into())
        }
    }
    let input = ScriptInput {
        rules: ScriptRules {
            time: Duration::from_secs(600),
            stop: Some(stop.clone()),
            ..ScriptRules::default()
        },
        ..ScriptInput::default()
    };
    let out = QuickJs.run(
        "pm.sendRequest('http://api.test/', () => { for (;;) {} });",
        input,
        &mut Stopping(stop),
    );
    assert_eq!(out.ended.as_deref(), Some("stopped with the run"));
}

#[test]
fn a_response_time_is_only_there_when_it_was_measured() {
    let script =
        "pm.test('fast', () => { pm.expect(pm.response.responseTime).to.be.below(200); });";
    let mut input = ScriptInput {
        response: Some(Answer {
            raw: RESPONSE.into(),
            time_ms: Some(12),
        }),
        ..ScriptInput::default()
    };
    let did = lines(QuickJs.run(script, input.clone(), &mut NoSending));
    assert_eq!(did, ["PASS fast"]);
    input.response = Some(RESPONSE.into());
    let did = lines(QuickJs.run(script, input, &mut NoSending));
    assert_eq!(
        did,
        ["NOT RUN fast: pm.response.responseTime without a measured time is not supported"]
    );
}

#[test]
fn a_script_cannot_take_more_than_its_memory_or_stack() {
    for greedy in [
        "'a'.repeat(2 ** 29);",
        "const a = []; for (;;) a.push('x'.repeat(1000) + a.length);",
        // Small pieces only: they fill the memory to the last bytes, so that
        // the engine has no room to make its error with and throws null.
        "let last = null; for (;;) last = { last };",
    ] {
        let out = outcome(greedy, false, Duration::from_secs(60));
        let why = out.ended.unwrap_or_default();
        // The reason names what noticed and the memory seen.
        println!("{greedy}: {why}");
        assert!(
            why.starts_with("stopped: it needed more than 64 MiB of memory ("),
            "{greedy}: {why}"
        );
    }
    let out = outcome(
        "function f() { f(); }\nf();",
        false,
        Duration::from_secs(60),
    );
    let why = out.ended.unwrap_or_default();
    assert!(why.contains("call stack"), "{why}");
}

/// The engine's own limit is off here, as if the platform's allocator did not
/// account for its blocks.
#[test]
fn memory_is_capped_without_the_engines_own_limit() {
    for greedy in [
        "const a = []; for (;;) a.push('x'.repeat(1000) + a.length);",
        "let last = null; for (;;) last = { last };",
        "const a = []; (async () => { for (;;) { await null; a.push('x'.repeat(1000) + a.length); } })();",
    ] {
        let clock = Clock::new(&ScriptRules::within(Duration::from_secs(60)));
        let out = start(greedy, ScriptInput::default(), clock, 0, &mut NoSending);
        let why = out.ended.unwrap_or_default();
        println!("{greedy}: {why}");
        assert!(
            why.starts_with("stopped: it needed more than 64 MiB of memory (found by"),
            "{greedy}: {why}"
        );
    }
}

/// Memory a script gave back before its error reached us cannot be measured
/// any more, so a thrown null is explained rather than passed on as "null".
#[test]
fn an_error_that_says_nothing_still_gets_a_reason() {
    for (script, says) in [
        ("throw null;", "it threw null. The engine also ends"),
        (
            "throw '';",
            "it threw a value with no text. The engine also ends",
        ),
        (
            "throw new Error();",
            "line 1: Error with no message. The engine also",
        ),
        ("throw undefined;", "it threw undefined"),
        ("throw 'why';", "why"),
    ] {
        let why = outcome(script, false, Duration::from_secs(30)).ended;
        let why = why.unwrap_or_default();
        assert!(why.starts_with(says), "{script}: {why}");
    }
}

#[test]
fn a_script_finds_nothing_but_the_language_and_pm() {
    for name in [
        "process",
        "std",
        "os",
        "fetch",
        "XMLHttpRequest",
        "WebSocket",
        "setTimeout",
        "Deno",
        "Bun",
        "module",
        "hostCall",
        "host",
    ] {
        let did = after(&format!("pm.variables.set('t', typeof {name});"));
        assert_eq!(did, ["t = undefined"], "{name}");
    }
    let did = after(
        "import('fs').then(() => pm.variables.set('in', 'yes'), () => pm.variables.set('in', 'no'));",
    );
    assert_eq!(did, ["in = no"]);
}

#[test]
fn a_script_leaves_nothing_for_the_next_one() {
    assert_eq!(
        after("globalThis.left = 1; Array.prototype.odd = 1;"),
        [""; 0]
    );
    assert_eq!(
        after("pm.variables.set('t', typeof left + ' ' + [].odd);"),
        ["t = undefined undefined"]
    );
}

#[test]
fn functions_loops_and_regular_expressions_run() {
    let did = after(
        r#"const seen = {};
for (const tag of pm.response.json().tags) seen[tag] = (seen[tag] || 0) + 1;
function twice(s) { return s + s; }
pm.variables.set("m", twice(Object.keys(seen).join("")) + "a1b2".replace(/\d/g, "-"));
var m = /"name":"(\w+)"/.exec(responseBody);
if (m && m[1] > "a") pm.variables.set("who", m[1]);
undeclared = 1;"#,
    );
    assert_eq!(did, ["m = ababa-b-", "who = bob"]);
}

#[test]
fn a_test_may_wait_and_one_that_never_ends_has_failed() {
    let did = after(
        r#"pm.test("later", async () => { await null; pm.expect(1).to.equal(1); });
pm.test("later no", async () => { await null; pm.expect(1).to.equal(2); });
pm.test("done", (done) => { Promise.resolve().then(() => done()); });
pm.test("never", (done) => {});
pm.test.skip("skipped", () => {});"#,
    );
    assert_eq!(
        did,
        [
            "PASS later",
            "FAIL later no: AssertionError: expected 1 to equal 2",
            "PASS done",
            "FAIL never: it did not finish",
            "NOT RUN skipped: the script skips it",
        ]
    );
}

#[test]
fn await_works_outside_a_function_and_a_lost_error_is_reported() {
    assert_eq!(
        after("const v = await Promise.resolve(3);\npm.variables.set('v', v);"),
        ["v = 3"]
    );
    assert_eq!(
        after("await new Promise(() => {});"),
        ["ended: it waits for something that never happens"]
    );
    let lost = after("(async () => { missing.call(); })();");
    assert_eq!(lost.len(), 1, "{lost:?}");
    assert!(lost[0].contains("missing is not defined"), "{lost:?}");
    let caught = after("const p = Promise.reject(new Error('e'));\np.catch(() => {});");
    assert_eq!(caught, [""; 0]);
}

#[test]
fn what_is_not_offered_is_named() {
    let did = after(
        r#"pm.test("cookies", () => { pm.expect(pm.cookies.get("a")).to.equal("b"); });
pm.test("module", () => { require("lodash"); });
pm.test("typo", () => { pm.expect(1).to.be.tru; });
pm.visualizer.set("<p>", {});"#,
    );
    assert_eq!(
        did,
        [
            "NOT RUN cookies: pm.cookies is not supported",
            "NOT RUN module: require(\"lodash\") is not supported",
            "NOT RUN typo: the assertion .tru is not supported",
            "note: pm.visualizer is not supported: nothing is drawn",
        ]
    );
    assert_eq!(
        before("\npm.request.body.raw = 'x';"),
        ["ended: line 2: setting pm.request.body.raw is not supported"]
    );
}

#[test]
fn chained_assertions_hold() {
    let did = after(
        r#"const d = pm.response.json();
pm.test("chains", () => {
  pm.expect(d.tags).to.have.length.above(1);
  pm.expect(d.tags).to.include.members(["b"]);
  pm.expect(d).to.include.keys("id", "name");
  pm.expect(d).to.have.nested.property("tags[1]", "b");
  pm.expect(d).to.have.property("nested").that.has.property("k").which.is.a("string");
  pm.expect(pm.response).to.have.status(201);
  pm.expect("a@b.test").to.match(/^\S+@\S+$/).and.not.include(" ");
  pm.expect(() => { throw new TypeError("odd"); }).to.throw(TypeError);
  pm.expect(2).to.satisfy((n) => n % 2 === 0);
});
pm.test("message", () => { pm.expect(1, "the count").to.equal(2); });"#,
    );
    assert_eq!(
        did,
        [
            "PASS chains",
            "FAIL message: AssertionError: the count: expected 1 to equal 2",
        ]
    );
}

/// The HMAC and the digest of the request's body, "hi", were made with
/// Node's crypto module.
#[test]
fn signing_scripts_find_the_crypto_they_use() {
    let did = before(
        r#"const CryptoJS = require("crypto-js");
const body = pm.request.body.raw;
const sig = CryptoJS.HmacSHA256(body, "Jefe").toString(CryptoJS.enc.Base64);
pm.request.headers.upsert({ key: "X-Sig", value: sig });
pm.request.headers.add({ key: "X-Hash", value: CryptoJS.SHA256(body) });
pm.variables.set("same", sig === pm.crypto.hmac("sha256", "Jefe", body, "base64"));
pm.variables.set("query", pm.request.url.getQueryString() + " " + pm.request.url.getHost());
pm.variables.set("sub", pm.jwt.decode(pm.jwt.sign({ sub: "bob" }, "k")).payload.sub);"#,
    );
    assert_eq!(
        did,
        [
            "header X-Sig: 5kAFY/gEa+GNy3cHPHKOBBFq2KAV185FucT7x8UvoXw=",
            "header X-Hash: 8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4",
            "same = true",
            "query = q=1 api.test",
            "sub = bob",
        ]
    );
}

#[test]
fn what_a_script_prints_is_kept_a_line_each() {
    let out = outcome(
        "console.log('a', 1, {b: 2}, undefined); console.warn('w'); console.error(new Error('e'));",
        false,
        Duration::from_secs(30),
    );
    assert_eq!(
        out.console,
        ["a 1 {\"b\":2} undefined", "warn: w", "error: Error: e"]
    );
}
