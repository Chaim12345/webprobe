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

/// A target that evaluates the busy-wait when `accepts` likes the text,
/// waiting the milliseconds in `b-a<N`; it logs every probe.
struct Target<F: Fn(&str) -> bool> {
    accepts: F,
    sent: Vec<String>,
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
    fn send(&mut self, payload: &str, _t: Duration) -> Option<Sent<usize>> {
        self.sent.push(payload.to_string());
        let d = if (self.accepts)(payload) {
            wait_ms(payload)
        } else {
            0
        };
        Some(Sent {
            probe: Probe {
                elapsed_ms: 30 + d,
                timed_out: false,
            },
            evidence: self.sent.len() - 1,
        })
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

#[test]
fn a_quick_page_is_held_for_seconds_with_a_new_canary_each_time() {
    let list = payloads("abc", ScanSpeed::Normal, kind("abc"));
    let mut t = Target {
        accepts: |p: &str| p.starts_with("abc'+"),
        sent: vec![],
    };
    let Outcome::Hit(hit) = run_ssjs_check(&mut t, "abc", &list, &cfg(3), &mut canaries()) else {
        panic!("no hit: {:?}", t.sent);
    };
    assert_eq!(waits(&t.sent), [4000, 0, 6000, 0, 6000, 0, 6000]);
    let canaries: std::collections::HashSet<_> = t
        .sent
        .iter()
        .map(|s| s[s.find("typeof ").unwrap() + 7..][..5].to_string())
        .collect();
    assert_eq!(canaries.len(), 7);
    assert_eq!(hit.context, JsContext::Single);
    assert_eq!(hit.canary, "cv001");
    assert_eq!(hit.sent.evidence, 0);
    assert!(
        hit.text.starts_with("'+(function(){if(typeof cv001===") && hit.text.contains("b-a<4000")
    );
}

/// The time of a slow page could hide the short delays.
#[test]
fn a_slow_page_gets_the_long_delays() {
    let list = payloads("abc", ScanSpeed::Normal, kind("abc"));
    let mut t = Target {
        accepts: |p: &str| p.starts_with("abc'+"),
        sent: vec![],
    };
    let cfg = TimingConfig {
        baseline_ms: QUICK_MS + 1,
        ..cfg(1)
    };
    let got = run_ssjs_check(&mut t, "abc", &list, &cfg, &mut canaries());
    assert!(matches!(got, Outcome::Hit(_)), "{:?}", t.sent);
    assert_eq!(waits(&t.sent), [20000, 2000, 22000]);
}

/// A server that adds up to five seconds of its own to every other answer.
struct Unsteady(Target<fn(&str) -> bool>);

impl TimedSend for Unsteady {
    type Evidence = usize;
    fn send(&mut self, payload: &str, t: Duration) -> Option<Sent<usize>> {
        let mut sent = self.0.send(payload, t)?;
        if self.0.sent.len().is_multiple_of(2) {
            sent.probe.elapsed_ms += 5000;
        }
        Some(sent)
    }
}

#[test]
fn a_pair_lost_with_short_delays_is_tried_with_long_ones() {
    let list = payloads("abc", ScanSpeed::Normal, kind("abc"));
    let run = |accepts: fn(&str) -> bool| {
        let mut t = Unsteady(Target {
            accepts,
            sent: vec![],
        });
        let got = run_ssjs_check(&mut t, "abc", &list, &cfg(1), &mut canaries());
        (matches!(got, Outcome::Hit(_)), waits(&t.0.sent))
    };
    // The control of the short pair took as long as its attack.
    assert_eq!(
        run(|p| p.starts_with("abc'+")),
        (true, vec![4000, 0, 6000, 20000, 2000, 22000])
    );
    // Its own time alone is no finding.
    assert_eq!(run(|_| false), (false, vec![4000]));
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
    // The Mongo payload delays only on its first try; the JSON break always.
    let first_seen = std::cell::Cell::new(false);
    let mut t = Target {
        accepts: |p: &str| {
            if p.contains("$where") {
                !first_seen.replace(true)
            } else {
                p.starts_with("1);")
            }
        },
        sent: vec![],
    };
    let Outcome::Hit(hit) = run_ssjs_check(&mut t, "{\"q\":1}", &list, &cfg(1), &mut canaries())
    else {
        panic!("no hit: {:?}", t.sent);
    };
    assert_eq!(hit.context, JsContext::Json);
    // Mongo: attack + one lost pair, and a long attack that delays no more;
    // single-quoted: one attack; JSON break: attack + pair.
    assert_eq!(t.sent.len(), 3 + 1 + 1 + 3);
}

#[test]
fn nothing_delays_nothing_is_reported() {
    let list = payloads("1", ScanSpeed::Thorough, kind("1"));
    let mut t = Target {
        accepts: |_: &str| false,
        sent: vec![],
    };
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
