use super::*;
use crate::scan::timing::{Probe, Sent, TimedSend, TimingConfig};
use std::time::Duration;

fn kind(v: &str) -> ValueKind {
    ValueKind::of(v, |s| {
        let t = s.trim();
        (t.starts_with('{') && t.ends_with('}')) || (t.starts_with('[') && t.ends_with(']'))
    })
}

fn contexts(v: &str, speed: ScanSpeed) -> Vec<(JsContext, bool)> {
    payloads(v, speed, kind(v))
        .into_iter()
        .map(|p| (p.context, p.append))
        .collect()
}

/// Burp 52685 at Normal speed (`qa/burp-captures-2026-12-11/timing-spot-check/`,
/// runs 1 to 4): `id=1` gets the unquoted payload in place of the value,
/// then the single-quoted one after it; the path filename `item` gets the
/// single-quoted one only. The canary was `d98nm`, `st8j9` and so on.
#[test]
fn the_normal_payloads_are_burps_byte_for_byte() {
    let got: Vec<String> = payloads("1", ScanSpeed::Normal, kind("1"))
        .iter()
        .map(|p| {
            format!(
                "{}{}",
                if p.append { "1" } else { "" },
                render(&p.template, "d98nm", 20)
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            "(function(){if(typeof d98nm==='undefined'){var a=new Date();do{var b=new Date();}while(b-a<20000);d98nm=1;}}())",
            "1'+(function(){if(typeof d98nm===\"undefined\"){var a=new Date();do{var b=new Date();}while(b-a<20000);d98nm=1;}}())+'",
        ]
    );
    assert_eq!(
        contexts("item", ScanSpeed::Normal),
        [(JsContext::Single, true)]
    );
}

#[test]
fn speed_and_value_kind_pick_the_payloads_as_ze6i() {
    use JsContext::*;
    assert_eq!(contexts("1", ScanSpeed::Fast), [(Unquoted, false)]);
    assert_eq!(contexts("abc", ScanSpeed::Fast), [(Single, true)]);
    assert_eq!(
        contexts("abc", ScanSpeed::Thorough),
        [(Double, true), (Single, true)]
    );
    assert_eq!(
        contexts("{\"a\":1}", ScanSpeed::Normal),
        [(MongoJson, false), (Single, true), (Json, false)]
    );
    assert_eq!(
        contexts("{\"a\":1}", ScanSpeed::Fast),
        [(MongoJson, false), (Single, true)]
    );
    // An integer or a date is never JSON.
    assert!(!kind("20261211").json && !kind("2026-12-11").json);
}

#[test]
fn the_where_member_goes_before_every_closing_brace_outside_strings() {
    let w = WHERE_MEMBER;
    assert_eq!(add_where("{}").unwrap(), format!("{{{w}}}"));
    assert_eq!(add_where("{\"a\":1}").unwrap(), format!("{{\"a\":1,{w}}}"));
    assert_eq!(
        add_where("{\"a\":1, }").unwrap(),
        format!("{{\"a\":1, {w}}}")
    );
    assert_eq!(
        add_where("{\"a\":{\"b\":\"}\\\"}\"}}").unwrap(),
        format!("{{\"a\":{{\"b\":\"}}\\\"}}\",{w}}},{w}}}")
    );
    assert_eq!(add_where(""), None);
}

/// Milliseconds for the n-th request, which carries this payload.
type Extra = Box<dyn Fn(usize, &str) -> u64>;

/// A target that evaluates the busy-wait when `accepts` likes the text,
/// waiting the milliseconds in `b-a<N`; it logs every probe. A canary it has
/// set stays set, as a global variable does outside strict mode.
struct Target<F: Fn(&str) -> bool> {
    accepts: F,
    /// What the n-th request takes on top.
    extra: Extra,
    /// Never answers a payload.
    drops: bool,
    sent: Vec<String>,
    /// Every request so far, those for the page itself as well.
    asked: usize,
    canaries: std::collections::HashSet<String>,
}

fn target<F: Fn(&str) -> bool>(accepts: F) -> Target<F> {
    Target {
        accepts,
        extra: Box::new(|_, _| 0),
        drops: false,
        sent: vec![],
        asked: 0,
        canaries: Default::default(),
    }
}

fn canary_of(text: &str) -> String {
    text[text.find("typeof ").unwrap() + 7..][..5].to_string()
}

fn wait_ms(text: &str) -> u64 {
    let Some(i) = text.find("b-a<") else {
        return 0;
    };
    text[i + 4..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>()
        .parse()
        .unwrap_or(0)
}

impl<F: Fn(&str) -> bool> TimedSend for Target<F> {
    type Evidence = usize;
    fn send(&mut self, payload: &str, timeout: Duration) -> Option<Sent<usize>> {
        self.sent.push(payload.to_string());
        self.asked += 1;
        let mut elapsed_ms = 30 + (self.extra)(self.asked, payload);
        if (self.accepts)(payload) && self.canaries.insert(canary_of(payload)) {
            elapsed_ms += wait_ms(payload);
        }
        let limit = timeout.as_millis() as u64;
        let timed_out = self.drops || elapsed_ms > limit;
        Some(Sent {
            probe: Probe {
                elapsed_ms: if timed_out { limit } else { elapsed_ms },
                timed_out,
            },
            evidence: self.sent.len() - 1,
        })
    }
    fn may_delay(
        &mut self,
        payload: &str,
        timeout: Duration,
        late: &dyn Fn(&Probe) -> bool,
    ) -> Option<bool> {
        self.send(payload, timeout).map(|sent| late(&sent.probe))
    }
    fn reference(&mut self, _baseline_ms: u64, _timeout: Duration) -> Outcome<u64> {
        self.asked += 1;
        Outcome::Hit(30 + (self.extra)(self.asked, ""))
    }
}

fn cfg(repeats: usize) -> TimingConfig {
    TimingConfig {
        baseline_ms: 30,
        repeats,
        encode_flags: 0,
    }
}

fn canaries() -> impl FnMut() -> String {
    let mut n = 0;
    move || {
        n += 1;
        format!("cv{n:03}")
    }
}

fn waits(sent: &[String]) -> Vec<u64> {
    sent.iter().map(|s| wait_ms(s)).collect()
}

/// The single-quoted payload after `abc`, which some targets below run.
fn single(payload: &str) -> bool {
    payload.starts_with("abc'+")
}

/// Checks the value `abc` of `t`.
fn check<F: Fn(&str) -> bool>(t: &mut Target<F>, cfg: &TimingConfig) -> Outcome<JsHit<usize>> {
    let list = payloads("abc", ScanSpeed::Normal, kind("abc"));
    run_ssjs_check(t, "abc", &list, cfg, &mut canaries())
}

/// The look, the attack, and the pairs. A canary used twice would be a global
/// variable by then, and the target would not wait again.
#[test]
fn a_quick_page_is_held_for_seconds_with_a_new_canary_each_time() {
    let mut t = target(single);
    let Outcome::Hit(hit) = check(&mut t, &cfg(3)) else {
        panic!("no hit: {:?}", t.sent);
    };
    assert_eq!(waits(&t.sent), [4000, 4000, 0, 6000, 0, 6000, 0, 6000]);
    assert_eq!(t.canaries.len(), 8);
    assert_eq!(hit.context, JsContext::Single);
    // What is reported is what was measured.
    assert_eq!(hit.canary, "cv002");
    assert_eq!(hit.sent.evidence, 1);
    assert!(t.sent[1].ends_with(&hit.text), "{}", hit.text);
    assert!(hit.text.contains("typeof cv002===") && hit.text.contains("b-a<4000"));
}

/// The time of a slow page could hide the short delays.
#[test]
fn a_slow_page_gets_the_long_delays() {
    let mut t = target(single);
    let cfg = TimingConfig {
        baseline_ms: QUICK_MS + 1,
        ..cfg(1)
    };
    assert!(matches!(check(&mut t, &cfg), Outcome::Hit(_)));
    assert_eq!(waits(&t.sent), [20000, 20000, 2000, 22000]);
}

#[test]
fn a_pair_lost_with_short_delays_is_tried_with_long_ones() {
    let mut t = target(single);
    // The control of the short pair takes as long as its attack.
    t.extra = Box::new(|n, _| if n == 4 { 5000 } else { 0 });
    assert!(matches!(check(&mut t, &cfg(1)), Outcome::Hit(_)));
    assert_eq!(
        waits(&t.sent),
        [4000, 4000, 0, 6000, 20000, 20000, 2000, 22000]
    );
}

/// Run twice, each time in a scope of its own, the payload waits twice.
#[test]
fn a_payload_that_runs_twice_is_found_with_the_long_delays() {
    let mut t = target(single);
    t.extra = Box::new(|_, payload| if single(payload) { wait_ms(payload) } else { 0 });
    assert!(matches!(check(&mut t, &cfg(3)), Outcome::Hit(_)));
}

/// One of two servers behind an address is slow, and gets every other
/// request: the attacks, when it goes wrong.
#[test]
fn stalls_that_fall_on_the_attacks_are_no_finding() {
    for turn in [0, 1] {
        for stall in (1000..=15000).step_by(250) {
            let mut t = target(|_: &str| false);
            t.extra = Box::new(move |n, _| if n % 2 == turn { stall } else { 0 });
            assert!(
                matches!(check(&mut t, &cfg(1)), Outcome::Miss),
                "{stall} ms, turn {turn}: {:?}",
                waits(&t.sent)
            );
            // The look and the attack were both late.
            let pairs = t.sent.iter().filter(|s| wait_ms(s) == 6000).count();
            assert_eq!(pairs > 0, turn == 1 && (4000..=5000).contains(&stall));
        }
    }
}

/// A filter that never answers the payload holds up the scan for three
/// timeouts, and is not asked for the long ones.
#[test]
fn a_dropped_payload_is_given_up_after_its_control() {
    let mut t = target(|_: &str| false);
    t.drops = true;
    assert!(matches!(check(&mut t, &cfg(3)), Outcome::Miss));
    assert_eq!(waits(&t.sent), [4000, 4000, 0]);
}

#[test]
fn a_canary_can_be_the_name_of_a_variable() {
    for _ in 0..500 {
        let canary = random_canary();
        assert_eq!(canary.len(), 5);
        assert!(
            canary.starts_with(|c: char| c.is_ascii_lowercase()),
            "{canary}"
        );
    }
}

#[test]
fn a_lost_pair_moves_on_to_the_next_payload() {
    let list = payloads("{\"q\":1}", ScanSpeed::Normal, kind("{\"q\":1}"));
    // The Mongo payload delays only the look and the attack after it; the JSON
    // break always.
    let mongo = std::cell::Cell::new(0);
    let mut t = target(|p: &str| {
        if p.contains("$where") {
            mongo.set(mongo.get() + 1);
            mongo.get() <= 2
        } else {
            p.starts_with("1);")
        }
    });
    let Outcome::Hit(hit) = run_ssjs_check(&mut t, "{\"q\":1}", &list, &cfg(1), &mut canaries())
    else {
        panic!("no hit: {:?}", t.sent);
    };
    assert_eq!(hit.context, JsContext::Json);
    // Mongo: look, attack and a lost pair, and a long look that delays no
    // more; single-quoted: a look; JSON break: look, attack and pair.
    assert_eq!(t.sent.len(), 4 + 1 + 1 + 4);
}

#[test]
fn nothing_delays_nothing_is_reported() {
    let list = payloads("1", ScanSpeed::Thorough, kind("1"));
    let mut t = target(|_: &str| false);
    assert!(matches!(
        run_ssjs_check(&mut t, "1", &list, &cfg(3), &mut canaries()),
        Outcome::Miss
    ));
    assert_eq!(t.sent.len(), list.len());
}

#[test]
fn the_detail_is_zwux_s() {
    let d = ssjs_detail(
        JsContext::Single,
        "value of the <b>q</b> URL parameter",
        "q URL parameter",
        "'+x<1+'",
        "TIMING.",
        "ab12c",
    );
    assert_eq!(
        d,
        "The value of the <b>q</b> URL parameter appears to be vulnerable to server-side JavaScript code injection attacks. The submitted value appears to be placed into a dynamically evaluated JavaScript statement, within a single-quoted context.<br><br>The payload <b>'+x&lt;1+'</b> was submitted in the q URL parameter. TIMING.<br><br>Please note that to manually reproduce this behavior using the reported request, you will need to change the name of the canary variable, which is currently ab12c."
    );
    let m = ssjs_detail(JsContext::MongoJson, "b", "p", "{}", "T.", "c");
    assert!(m.contains("within a JSON object in a MongoDB query.<br><br>The name/value pair <b>{}</b> was added to the JSON object in the p. T."));
}
