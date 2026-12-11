use super::*;
use crate::scan::timing::{Probe, Schedule, Sent, TimedSend, TimingConfig};
use std::time::Duration;

#[test]
fn the_lists_have_burps_sizes_and_order() {
    let n = |s| all_languages().filter(|p| p.speed <= s).count();
    assert_eq!(
        [
            n(ScanSpeed::Fast),
            n(ScanSpeed::Normal),
            n(ScanSpeed::Thorough)
        ],
        [1, 5, 11]
    );
    let langs: Vec<Lang> = all_languages().map(|p| p.lang).collect();
    assert_eq!(langs[0], Lang::Python);
    assert_eq!(*langs.last().unwrap(), Lang::Perl);
    assert_eq!(UNIDENTIFIED.len(), 4);
    assert!(
        PYTHON[0]
            .template
            .contains("range(1):\\n import time\\n time.sleep(%%)")
    );
    assert_eq!(confirm_variants(&UNIDENTIFIED[0]).len(), 3);
    assert_eq!(confirm_variants(&UNIDENTIFIED[1]).len(), 2);
    assert!(PHP[1].applies("12") && !PHP[0].applies("12"));
}

/// Burp 52685 (`qa/burp-captures-2026-12-11/timing-spot-check/`, runs 1
/// and 6): the unquoted Python payload goes to `id=1`, the single-quoted
/// one to `q=abc` and to the path filename `item`, never the other way.
#[test]
fn unquoted_payloads_go_to_integer_values_and_quoted_ones_to_the_rest() {
    let (unquoted, single) = (&PYTHON[0], &PYTHON[1]);
    assert!(unquoted.applies("1") && !single.applies("1"));
    for v in ["abc", "item"] {
        assert!(!unquoted.applies(v) && single.applies(v), "{v}");
    }
    // A date-like value takes the unquoted form too, as for SQL.
    assert!(unquoted.applies("2026-12-11"));
}

/// A target that runs `sleep(N)` when `accepts` likes the text.
struct Target<F: Fn(&str) -> bool> {
    accepts: F,
    sent: Vec<String>,
}

fn delay_secs(text: &str) -> u64 {
    let Some(i) = text.find("sleep(") else {
        return 0;
    };
    let rest = text[i + 6..]
        .trim_start_matches("hexdec(dechex(")
        .trim_start_matches("lc(");
    rest.chars()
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
            delay_secs(payload)
        } else {
            0
        };
        Some(Sent {
            probe: Probe {
                elapsed_ms: 40 + d * 1000,
                timed_out: false,
            },
            evidence: self.sent.len() - 1,
        })
    }
}

fn cfg() -> TimingConfig {
    TimingConfig {
        baseline_ms: 40,
        repeats: 2,
        encode_flags: 0,
    }
}

#[test]
fn an_unidentified_hit_is_narrowed_to_php_by_its_variant() {
    // PHP in a double-quoted string: interpolation runs, Ruby's .to_i and
    // Perl's lc() do not exist.
    let mut t = Target {
        accepts: |s: &str| s.contains("{${sleep(") && !s.contains(".to_i") && !s.contains("lc("),
        sent: vec![],
    };
    let Outcome::Hit(hit) = run_code_time_check(
        &mut t,
        "abc",
        ScanSpeed::Fast,
        &Schedule::STANDARD,
        &cfg(),
        false,
    ) else {
        panic!("expected a hit")
    };
    assert_eq!(
        (hit.payload.lang, hit.payload.quote),
        (Lang::Php, Quote::Interpolated)
    );
    assert_eq!(hit.text, "{${sleep(hexdec(dechex(20)))}}");
    // The generic test (1 + 2*2), Ruby's variant pair (2), PHP's variant
    // pair (2). Python's Fast payload is unquoted, so a string value never
    // gets it (Burp 52685, run 6 of the timing spot check).
    assert_eq!(t.sent.len(), 5 + 2 + 2);
    assert_eq!(hit.sent.evidence, 8, "the variant's attack is the evidence");
    assert!(t.sent.iter().all(|s| !s.starts_with("eval(compile(")));
    assert!(
        t.sent[0].starts_with("abc{${sleep(20)}}"),
        "the rest is appended"
    );
}

#[test]
fn a_hit_no_variant_confirms_stays_unidentified() {
    let mut t = Target {
        accepts: |s: &str| {
            s.contains("{${sleep(")
                && !s.contains(".to_i")
                && !s.contains("lc(")
                && !s.contains("hexdec")
        },
        sent: vec![],
    };
    let Outcome::Hit(hit) = run_code_time_check(
        &mut t,
        "abc",
        ScanSpeed::Fast,
        &Schedule::STANDARD,
        &cfg(),
        false,
    ) else {
        panic!("expected a hit")
    };
    assert_eq!(hit.payload.lang, Lang::Unidentified);
    assert_eq!(hit.sent.evidence, 0, "the generic's first attack");
    assert_eq!(t.sent.len(), 5 + 3 * 2);
}

#[test]
fn after_an_sql_finding_only_the_typed_languages_run() {
    let mut t = Target {
        accepts: |s: &str| s.contains("'.sleep(lc("),
        sent: vec![],
    };
    let Outcome::Hit(hit) = run_code_time_check(
        &mut t,
        "abc",
        ScanSpeed::Normal,
        &Schedule::STANDARD,
        &cfg(),
        true,
    ) else {
        panic!("expected a hit")
    };
    assert_eq!(
        (hit.payload.lang, hit.payload.quote),
        (Lang::Perl, Quote::Single)
    );
    // Python single, Ruby single, PHP single miss; Perl single hits. The
    // unquoted Python payload is not for a string value.
    assert_eq!(t.sent.len(), 3 + 5);
    assert!(
        t.sent.iter().all(|s| !s.contains("{${")),
        "no unidentified payloads"
    );
}

#[test]
fn an_integer_value_gets_only_unquoted_payloads() {
    let mut t = Target {
        accepts: |_: &str| false,
        sent: vec![],
    };
    let _ = run_code_time_check(
        &mut t,
        "7",
        ScanSpeed::Thorough,
        &Schedule::STANDARD,
        &cfg(),
        false,
    );
    // Python unquoted, then unidentified unquoted: one request each.
    assert_eq!(t.sent.len(), 2);
}

#[test]
fn the_details_follow_burps_wording() {
    assert_eq!(
        code_time_detail(
            Lang::Python,
            Quote::Single,
            "<b>q</b> parameter",
            "q parameter",
            "'+x+'",
            "T."
        ),
        "The <b>q</b> parameter appears to be vulnerable to Python code injection attacks. The submitted value appears to be placed into a dynamically evaluated Python statement, within a single-quoted context.<br><br>The payload <b>'+x+'</b> was submitted in the q parameter. T."
    );
    let u = code_time_detail(
        Lang::Unidentified,
        Quote::Interpolated,
        "B",
        "P",
        "{x}",
        "T.",
    );
    assert!(u.starts_with("The B appears to be vulnerable to code injection attacks. The submitted value appears to be placed into a dynamically evaluated statement, within a double-quoted context. Burp was unable"));
    assert_eq!(
        Lang::Unidentified.issue_name(),
        "Unidentified code injection"
    );
}
