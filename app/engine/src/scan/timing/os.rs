//! Time-based OS command injection (51467 `Zx8l` over `Zwj_` with the
//! `Zse1.Ze` ping schedule, payload list `Zxom.ZQ`, issue text `Zwu8` and
//! `Zh1`).

use super::{Outcome, Placed, Schedule, Sent, TimedSend, TimingConfig, test_payload};
use crate::scan::ScanSpeed;
use ScanSpeed::{Fast as F, Normal as N, Thorough as T};

/// One ping payload. All are quoted-style (`Zuwg`), which Burp never tries
/// on an integer value, and all are appended to the value. `meta` is the
/// shell metacharacter the issue text names (`Zwu8`): 1 pipe, 2 ampersand,
/// 8 newline, 32 dollar; any other value reads "various shell
/// metacharacters".
#[derive(Clone, Copy, Debug)]
pub struct OsTimePayload {
    pub template: &'static str,
    pub speed: ScanSpeed,
    pub meta: u8,
}

const fn p(speed: ScanSpeed, meta: u8, template: &'static str) -> OsTimePayload {
    OsTimePayload {
        template,
        speed,
        meta,
    }
}

/// Burp 2026.11.3's list (#1446, `qa/burp-captures-2026-12-11/timing-spot-check/`
/// `req2.jsonl`): against 2026.7 every Windows `ping -n` also gets `-w`
/// with the same count, the first payload's Unix pings lose their
/// backticks, and a sixth Normal-speed payload runs the ping in backticks.
/// The Thorough entries were not observed (a Normal-speed run).
pub static OS_PING: &[OsTimePayload] = &[
    p(
        F,
        17,
        "|ping -n %% -w %% 127.0.0.1||ping -c %% 127.0.0.1 #' |ping -n %% -w %% 127.0.0.1||ping -c %% 127.0.0.1 #\\\" |ping -n %% -w %% 127.0.0.1||ping -c %% 127.0.0.1",
    ),
    p(N, 1, "|ping -c %% 127.0.0.1||x"),
    p(N, 2, "&ping -n %% -w %% 127.0.0.1&"),
    p(N, 1, "'|ping -c %% 127.0.0.1 #"),
    p(N, 1, "\"|ping -n %% -w %% 127.0.0.1 ||"),
    p(N, 16, "`ping -c %% 127.0.0.1`"),
    p(T, 2, "&ping -c %% 127.0.0.1&"),
    p(T, 8, "\nping -c %% 127.0.0.1\n"),
    p(T, 32, "$(ping -c %% 127.0.0.1)"),
];

/// `Zwu8`: the metacharacter phrase for one payload.
pub fn meta_phrase(meta: u8) -> &'static str {
    match meta {
        1 => "the pipe character (|)",
        2 => "the ampersand character (&)",
        4 => "the semi-colon character",
        8 => "newline characters",
        16 => "backtick characters (`)",
        32 => "the dollar character",
        _ => "various shell metacharacters",
    }
}

/// A confirmed time-based command injection.
pub struct OsTimeHit<E> {
    pub payload: &'static OsTimePayload,
    /// The attack payload as submitted (delay filled in).
    pub text: String,
    pub sent: Sent<E>,
}

/// The ping list in order; the first confirmed payload wins. Encoding flags
/// are always 0 here (`Zx8l` passes 0).
///
/// Burp tries none of them on an integer value. A shell reads what follows
/// a number as it reads what follows a word, and a numeric id is the most
/// common value there is, so only the Fast speed skips them (#1831).
pub fn run_os_time_check<S: TimedSend>(
    s: &mut S,
    value: &str,
    speed: ScanSpeed,
    sched: &Schedule,
    cfg: &TimingConfig,
) -> Outcome<OsTimeHit<S::Evidence>> {
    if speed == F && super::sql::value_is_integer(value) {
        return Outcome::Miss;
    }
    let cfg = TimingConfig {
        encode_flags: 0,
        ..*cfg
    };
    for pl in OS_PING.iter().filter(|p| p.speed <= speed) {
        let mut ap = Placed {
            inner: &mut *s,
            prefix: value,
        };
        match test_payload(&mut ap, pl.template, sched, &cfg) {
            Outcome::Stopped => return Outcome::Stopped,
            Outcome::Miss => {}
            Outcome::Hit(sent) => {
                return Outcome::Hit(OsTimeHit {
                    payload: pl,
                    text: super::render(pl.template, sched.attack.delay_s, 0),
                    sent,
                });
            }
        }
    }
    Outcome::Miss
}

/// `Zwu8` + `Zh1` for a time-based finding alone: the point, the
/// metacharacter, the "output not returned" sentence, then the payload and
/// timing paragraph.
pub fn os_time_detail(
    point_bold: &str,
    point: &str,
    meta: u8,
    payload: &str,
    timing: &str,
) -> String {
    format!(
        "The {point_bold} appears to be vulnerable to OS command injection attacks. It is possible to use {} to inject arbitrary OS commands. The command output does not appear to be returned in the application's responses, however it is possible to inject time delay commands to verify the existence of the vulnerability.<br><br>The payload <b>{}</b> was submitted in the {point}. {timing}",
        meta_phrase(meta),
        super::payload_html(payload),
    )
}

#[cfg(test)]
#[path = "os_tests.rs"]
mod tests;
