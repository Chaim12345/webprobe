use super::*;

/// A target scripted by the delay number in the payload text: `respond` maps
/// (delay seconds found, call index) to a probe. Records every send.
struct Scripted<F: FnMut(u32, usize) -> Probe> {
    respond: F,
    sent: Vec<(String, Duration)>,
    stop_after: Option<usize>,
}

impl<F: FnMut(u32, usize) -> Probe> Scripted<F> {
    fn new(respond: F) -> Self {
        Scripted {
            respond,
            sent: Vec::new(),
            stop_after: None,
        }
    }
}

fn delay_in(payload: &str) -> u32 {
    let start = payload.find("sleep(").map(|i| i + 6).unwrap_or(0);
    payload[start..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>()
        .parse()
        .unwrap_or(0)
}

impl<F: FnMut(u32, usize) -> Probe> TimedSend for Scripted<F> {
    type Evidence = usize;
    fn send(&mut self, payload: &str, timeout: Duration) -> Option<Sent<usize>> {
        let n = self.sent.len();
        if self.stop_after == Some(n) {
            return None;
        }
        self.sent.push((payload.to_string(), timeout));
        Some(Sent {
            probe: (self.respond)(delay_in(payload), n),
            evidence: n,
        })
    }
}

fn ms(elapsed_ms: u64) -> Probe {
    Probe {
        elapsed_ms,
        timed_out: false,
    }
}

const TIMED_OUT: Probe = Probe {
    elapsed_ms: 0,
    timed_out: true,
};
const T: &str = "x'and(sleep(%%))--";

fn cfg(repeats: usize) -> TimingConfig {
    TimingConfig {
        baseline_ms: 100,
        repeats,
        encode_flags: 0,
    }
}

#[test]
fn a_target_that_honours_the_delay_is_a_hit_after_one_plus_two_r_sends() {
    for (accuracy, r) in [
        (webprobe_variations::Accuracy::MinimizeFalseNegatives, 2),
        (webprobe_variations::Accuracy::Normal, 3),
        (webprobe_variations::Accuracy::MinimizeFalsePositives, 6),
    ] {
        assert_eq!(accuracy.timing_repeats(), r);
        let mut s = Scripted::new(|d, _| ms(120 + u64::from(d) * 1000));
        let out = test_payload(&mut s, T, &Schedule::STANDARD, &cfg(r));
        assert!(
            matches!(out, Outcome::Hit(Sent { evidence: 0, .. })),
            "first attack is the evidence"
        );
        assert_eq!(s.sent.len(), 1 + 2 * r);
        let order: Vec<u32> = s.sent.iter().map(|(p, _)| delay_in(p)).collect();
        let mut want = vec![20];
        for _ in 0..r {
            want.extend([0, 20]);
        }
        assert_eq!(order, want, "attack, then control/attack pairs");
    }
}

#[test]
fn an_undelayed_first_attack_costs_one_request() {
    let mut s = Scripted::new(|_, _| ms(130));
    assert!(matches!(
        test_payload(&mut s, T, &Schedule::STANDARD, &cfg(3)),
        Outcome::Miss
    ));
    assert_eq!(s.sent.len(), 1);
}

#[test]
fn the_ratio_and_the_floor_bound_a_standard_attack() {
    let st = Schedule::STANDARD;
    assert!(
        !st.delayed(&ms(15_099), 100),
        "14 999 ms over the reference is short"
    );
    assert!(
        st.delayed(&ms(19_100), 100),
        "19 000 ms over, above the floor"
    );
    assert!(
        !st.delayed(&ms(19_000), 0),
        "the floor is strict: elapsed > 19 000"
    );
    assert!(st.delayed(&ms(19_001), 0));
    assert!(
        !st.delayed(&ms(19_500), 5_000),
        "15 000 ms over the reference is needed"
    );
    assert!(st.delayed(&ms(20_000), 5_000));
    assert!(st.delayed(&TIMED_OUT, 0), "a timed-out attack is delayed");
    assert!(
        !st.delayed(&ms(10), 50),
        "a reference larger than elapsed is not a hit"
    );
}

#[test]
fn the_os_schedule_needs_15750_over_and_more_than_20000() {
    let os = Schedule::OS_PING;
    assert!(!os.delayed(&ms(15_749), 0));
    assert!(!os.delayed(&ms(20_000), 0));
    assert!(os.delayed(&ms(20_001), 0));
    assert!(!os.delayed(&ms(21_000), 5_251));
    assert!(os.delayed(&ms(21_000), 5_250));
}

#[test]
fn a_slow_or_timed_out_control_fails_the_pair() {
    let st = Schedule::STANDARD;
    assert!(
        !st.delayed_vs(&ms(21_000), &ms(21_000)),
        "slow control absorbs the delay"
    );
    assert!(
        !st.delayed_vs(&TIMED_OUT, &TIMED_OUT),
        "timed-out control kills the pair"
    );
    assert!(st.delayed_vs(&TIMED_OUT, &ms(100)));
    // A target slow on every request: the first attack passes against the
    // baseline, the first pair fails, and the test stops there.
    let mut s = Scripted::new(|_, _| ms(21_000));
    assert!(matches!(
        test_payload(&mut s, T, &st, &cfg(3)),
        Outcome::Miss
    ));
    assert_eq!(s.sent.len(), 3);
}

#[test]
fn timeouts_are_the_offset_plus_the_baseline_with_a_fallback() {
    let mut s = Scripted::new(|d, _| ms(u64::from(d) * 1000 + 50));
    let _ = test_payload(
        &mut s,
        T,
        &Schedule::STANDARD,
        &TimingConfig {
            baseline_ms: 250,
            repeats: 2,
            encode_flags: 0,
        },
    );
    assert!(
        s.sent
            .iter()
            .all(|(_, t)| *t == Duration::from_millis(22_250))
    );
    let os = Schedule::OS_PING;
    assert_eq!(os.timeout(&os.attack, 1_000), Duration::from_secs(24));
    assert_eq!(os.timeout(&os.control, 0), Duration::from_secs(23));
    assert_eq!(
        Schedule::STANDARD.timeout(&Schedule::STANDARD.attack, 3_600_000),
        Duration::from_secs(60)
    );
}

#[test]
fn the_template_gets_the_delay_then_the_encoding() {
    assert_eq!(render("sleep(%%)", 20, 0), "sleep(20)");
    assert_eq!(
        render("'||pg_sleep(%%)--", 0, 1),
        "%27%7c%7cpg%5fsleep%280%29%2d%2d"
    );
    assert_eq!(render("'x", 20, 2), "\0'x");
    assert_eq!(render("'x", 20, 3), "%27x", "bit 1 wins over bit 2");
    assert_eq!(
        encode("\u{263a}", 1),
        "%3a",
        "only the last two hex digits are kept"
    );
}

#[test]
fn a_list_stops_at_the_first_accepted_hit_and_skips_a_declined_one() {
    let templates = ["a sleep(%%)", "b sleep(%%)", "c sleep(%%)"];
    // Every payload honours the delay; the caller declines the first hit.
    let mut s = Scripted::new(|d, _| ms(100 + u64::from(d) * 1000));
    let mut first = true;
    let mut s0 = Scripted::new(|_, _| ms(100));
    assert!(matches!(
        scan_list(&mut s0, templates, &Schedule::STANDARD, &cfg(2), |_, _| {
            true
        }),
        Outcome::Miss
    ));
    assert_eq!(
        s0.sent.len(),
        3,
        "one request per payload on a target that never waits"
    );
    let out = scan_list(&mut s, templates, &Schedule::STANDARD, &cfg(2), |_, _| {
        let take = !first;
        first = false;
        take
    });
    let Outcome::Hit((i, _)) = out else {
        panic!("expected a hit")
    };
    assert_eq!(i, 1, "the first hit was declined, the second taken");
    assert_eq!(s.sent.len(), 10);
}

#[test]
fn a_stop_mid_test_is_reported_as_stopped() {
    let mut s = Scripted::new(|d, _| ms(100 + u64::from(d) * 1000));
    s.stop_after = Some(2);
    assert!(matches!(
        test_payload(&mut s, T, &Schedule::STANDARD, &cfg(3)),
        Outcome::Stopped
    ));
    assert_eq!(s.sent.len(), 2);
}

#[test]
fn a_shrunk_unit_scales_the_thresholds_but_not_the_payload_text() {
    let fast = Schedule::STANDARD.with_unit(Duration::from_millis(10));
    assert_eq!(fast.delay_ms(), 200);
    assert!(fast.delayed(&ms(191), 0) && !fast.delayed(&ms(190), 0));
    assert!(
        !fast.delayed(&ms(240), 100),
        "150 ms over the reference is needed"
    );
    assert_eq!(fast.timeout(&fast.attack, 5), Duration::from_millis(225));
    let mut s = Scripted::new(|d, _| ms(u64::from(d) * 10 + 5));
    assert!(matches!(
        test_payload(
            &mut s,
            T,
            &fast,
            &TimingConfig {
                baseline_ms: 5,
                repeats: 2,
                encode_flags: 0
            }
        ),
        Outcome::Hit(_)
    ));
    assert!(s.sent[0].0.contains("sleep(20)"));
}
