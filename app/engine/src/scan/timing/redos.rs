//! Slow regular expressions (WebProbe extra, no Burp counterpart). A pattern
//! with a repeat inside a repeat, such as `([0-9]+)+#`, tries every way to
//! split a run of characters before it gives up, so each character more
//! doubles the time or worse.
//!
//! The run grows in small steps from a length that costs even such a pattern
//! a few milliseconds, and stops at the first answer that is late. So the
//! target is kept busy for seconds at most, and a server that answers one
//! request at a time is not taken down by the test.

use super::{Outcome, Probe, Sent, TimedSend};
use std::cell::Cell;
use std::time::Duration;

/// What the run is made of: a digit is taken by `\d`, `\w` and most classes,
/// a letter by the ones for letters only.
const FILLS: &[char] = &['1', 'a'];
/// Ends the run with what hardly any class takes, so the match fails.
const END: char = '!';
const SHORTEST: usize = 16;
const LONGEST: usize = 34;
/// An answer this much later than the reference is worth measuring.
const LATE_MS: u64 = 600;
/// Below this the next look is longer by four characters, else by two.
const QUICK_MS: u64 = 30;
const TIMEOUT: Duration = Duration::from_secs(30);
/// So many late answers that turn out not to come from a pattern end the
/// test: the value is slow for another reason, and each look costs as much.
const UNCLEAR_AT_MOST: usize = 3;

/// A confirmed slow pattern.
pub struct RedosHit<E> {
    pub payload: String,
    /// The answer to `payload`.
    pub sent: Sent<E>,
    /// The run's length in `payload`, and the times of three lengths.
    pub length: usize,
    pub shorter_ms: u64,
    pub longer_ms: u64,
}

fn run_of(fill: char, n: usize) -> String {
    let mut s: String = std::iter::repeat_n(fill, n).collect();
    s.push(END);
    s
}

/// What the looks at a growing run came to.
enum Looks {
    /// The first length whose answer is late.
    Late(usize),
    NoneLate,
    /// An answer did not come at all, and no shorter run is just late.
    NoAnswer,
    Stopped,
}

/// Looks from length `n` on, beside the scan's other requests. When a run gets
/// no answer, the lengths skipped before it are tried one by one: a steep
/// pattern goes from quick to endless in a few characters. Nothing longer is
/// sent then.
fn late_length<S: TimedSend>(s: &mut S, fill: char, mut n: usize, baseline_ms: u64) -> Looks {
    let mut longest = LONGEST;
    let mut step = 1;
    let mut unanswered = false;
    while n <= longest {
        let took = Cell::new(0);
        let timed_out = Cell::new(false);
        let late = |p: &Probe| {
            took.set(p.elapsed_ms.saturating_sub(baseline_ms));
            timed_out.set(p.timed_out);
            p.timed_out || took.get() >= LATE_MS
        };
        match s.may_delay(&run_of(fill, n), TIMEOUT, &late) {
            None => return Looks::Stopped,
            Some(true) if timed_out.get() => {
                if unanswered {
                    return Looks::NoAnswer;
                }
                unanswered = true;
                longest = n - 1;
                n = n + 1 - step;
                step = 1;
            }
            Some(true) => return Looks::Late(n),
            Some(false) => {
                step = match took.get() {
                    _ if unanswered => 1,
                    ms if ms < QUICK_MS => 4,
                    _ => 2,
                };
                n += step;
            }
        }
    }
    if unanswered {
        Looks::NoAnswer
    } else {
        Looks::NoneLate
    }
}

/// Whether four characters less take a small part of the time and one more
/// takes much longer. A value that is refused, looked up or sent on somewhere
/// may be slow, but not in this way.
fn grows<S: TimedSend>(
    s: &mut S,
    fill: char,
    n: usize,
    reference_ms: u64,
) -> Outcome<RedosHit<S::Evidence>> {
    let payload = run_of(fill, n);
    let Some(sent) = s.send(&payload, TIMEOUT) else {
        return Outcome::Stopped;
    };
    let extra = |p: &Probe| p.elapsed_ms.saturating_sub(reference_ms);
    let at = extra(&sent.probe);
    if sent.probe.timed_out || at < LATE_MS / 2 {
        return Outcome::Miss;
    }
    let Some(shorter) = s.send(&run_of(fill, n - 4), TIMEOUT) else {
        return Outcome::Stopped;
    };
    if shorter.probe.timed_out || extra(&shorter.probe) > at / 4 {
        return Outcome::Miss;
    }
    let Some(longer) = s.send(&run_of(fill, n + 1), TIMEOUT) else {
        return Outcome::Stopped;
    };
    if !longer.probe.timed_out && extra(&longer.probe) < at * 3 / 2 {
        return Outcome::Miss;
    }
    Outcome::Hit(RedosHit {
        payload,
        length: n,
        shorter_ms: shorter.probe.elapsed_ms,
        longer_ms: longer.probe.elapsed_ms,
        sent,
    })
}

pub fn run_redos_check<S: TimedSend>(
    s: &mut S,
    baseline_ms: u64,
    repeats: usize,
) -> Outcome<RedosHit<S::Evidence>> {
    let mut unclear = 0;
    for &fill in FILLS {
        let mut from = SHORTEST;
        loop {
            let n = match late_length(s, fill, from, baseline_ms) {
                Looks::Late(n) => n,
                Looks::NoneLate => break,
                Looks::NoAnswer => return Outcome::Miss,
                Looks::Stopped => return Outcome::Stopped,
            };
            let reference_ms = match s.reference(baseline_ms, TIMEOUT) {
                Outcome::Hit(ms) => ms,
                Outcome::Miss => return Outcome::Miss,
                Outcome::Stopped => return Outcome::Stopped,
            };
            let mut hit = None;
            for _ in 0..repeats.max(2) {
                match grows(s, fill, n, reference_ms) {
                    Outcome::Hit(h) => hit = hit.or(Some(h)),
                    Outcome::Miss => {
                        hit = None;
                        break;
                    }
                    Outcome::Stopped => return Outcome::Stopped,
                }
            }
            if let Some(hit) = hit {
                return Outcome::Hit(hit);
            }
            // Late for another reason, such as a busy server: go on, but not
            // for long.
            unclear += 1;
            if unclear >= UNCLEAR_AT_MOST {
                return Outcome::Miss;
            }
            from = n + 2;
        }
    }
    Outcome::Miss
}

pub fn redos_detail<E>(
    hit: &RedosHit<E>,
    field: &str,
    field_short: &str,
    reference_ms: u64,
) -> String {
    format!(
        "The {field} appears to be checked with a regular expression that takes exponential time. The payload <b>{}</b>, one character repeated {} times and an exclamation mark, was submitted in the {field_short}. The application took <b>{}</b> milliseconds to answer. With four characters less it took <b>{}</b> milliseconds, with one more <b>{}</b> milliseconds, and the original request took <b>{reference_ms}</b> milliseconds. The measurements were repeated with the same result.<br><br>A somewhat longer value would keep the server busy for hours. No such value was sent, and because ordinary test values can have the same effect, no other check was run on this value.",
        super::payload_html(&hit.payload),
        hit.length,
        hit.sent.probe.elapsed_ms,
        hit.shorter_ms,
        hit.longer_ms,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Sim<F: Fn(&str) -> u64> {
        ms: F,
        log: Vec<(String, u64)>,
    }
    impl<F: Fn(&str) -> u64> TimedSend for Sim<F> {
        type Evidence = ();
        fn send(&mut self, payload: &str, timeout: Duration) -> Option<Sent<()>> {
            let ms = (self.ms)(payload);
            self.log.push((payload.to_string(), ms));
            let limit = timeout.as_millis() as u64;
            Some(Sent {
                probe: Probe {
                    elapsed_ms: ms.min(limit),
                    timed_out: ms > limit,
                },
                evidence: (),
            })
        }
        fn may_delay(
            &mut self,
            payload: &str,
            timeout: Duration,
            late: &dyn Fn(&Probe) -> bool,
        ) -> Option<bool> {
            self.send(payload, timeout).map(|s| late(&s.probe))
        }
    }
    fn check(ms: impl Fn(&str) -> u64) -> (Option<RedosHit<()>>, Vec<(String, u64)>) {
        let mut s = Sim { ms, log: vec![] };
        let hit = match run_redos_check(&mut s, 5, 2) {
            Outcome::Hit(h) => Some(h),
            _ => None,
        };
        (hit, s.log)
    }
    /// The time of a pattern that multiplies by `base` for each `fill`.
    fn slow(p: &str, fill: char, base: f64, div: f64) -> u64 {
        let n = p.chars().filter(|&c| c == fill).count();
        5 + (base.powi(n as i32) / div) as u64
    }

    #[test]
    fn exponential_patterns_are_found_without_a_long_wait() {
        // Figures of VAmPI's (Python) and NodeGoat's (Node.js) patterns, and
        // one that grows threefold.
        for (fill, base, div) in [('1', 2.0, 26e3), ('1', 2.0, 86e3), ('a', 3.0, 1e6)] {
            let (hit, log) = check(|p| slow(p, fill, base, div));
            let hit = hit.unwrap_or_else(|| panic!("{fill} {base} {div}: {log:?}"));
            assert!(hit.payload.starts_with(fill));
            let longest = log.iter().map(|(_, ms)| *ms).max().unwrap();
            assert!(longest < 30_000, "{log:?}");
        }
    }

    #[test]
    fn an_answer_that_was_late_by_chance_does_not_end_the_test() {
        let first = Cell::new(true);
        let (hit, _) = check(|p| match first.replace(false) {
            true => 1000,
            false => slow(p, '1', 2.0, 26e3),
        });
        assert!(hit.is_some());
    }

    #[test]
    fn other_slow_answers_are_not_reported() {
        // Quick; always slow; slow from some length on; slower by the length.
        assert!(check(|_| 5).0.is_none());
        assert_eq!(check(|_| 5).1.len(), 10);
        assert!(check(|_| 3000).0.is_none());
        assert!(check(|p| if p.len() > 24 { 2000 } else { 5 }).0.is_none());
        assert!(check(|p| 40 * p.len() as u64).0.is_none());
    }

    #[test]
    fn a_value_that_is_slow_anyway_is_left_soon() {
        // Always slow, never answered, and not answered from some length on.
        let (hit, log) = check(|_| 3000);
        assert!(hit.is_none() && log.len() <= 9, "{log:?}");
        let (hit, log) = check(|_| 60_000);
        assert!(hit.is_none() && log.len() == 1, "{log:?}");
        let (hit, log) = check(|p| if p.len() > 24 { 60_000 } else { 5 });
        assert!(hit.is_none(), "{log:?}");
        let unanswered = log.iter().filter(|(_, ms)| *ms > 30_000);
        assert!(unanswered.count() <= 2, "{log:?}");
    }

    #[test]
    fn a_steep_pattern_is_found_from_the_lengths_that_were_skipped() {
        // 20 ms for 16 characters, and eight times as long for each more.
        let (hit, log) = check(|p| slow(p, '1', 8.0, 8f64.powi(16) / 20.0));
        assert!(hit.is_some(), "{log:?}");
        let longest = log.iter().map(|(p, _)| p.len()).max();
        assert_eq!(longest, Some(21), "{log:?}");
    }
}
