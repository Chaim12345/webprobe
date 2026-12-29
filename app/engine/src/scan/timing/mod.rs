//! Burp's shared timing engine for time-based checks (51467 `Zwj_`, `Zuwi`,
//! `Zp0x`, `Zse1`, `Ziwr`, `Zw9s.Ze`). See docs/specs/timing-engine-research.md.
//!
//! A payload template carries `%%` where the delay in whole seconds goes. One
//! payload test sends the attack once against the stored baseline, then R
//! control/attack pairs (R from the scan accuracy). The engine never reads a
//! clock: the transport measures each probe, so tests run on scripted timings.

use std::time::Duration;

/// The delay placeholder in a payload template.
pub const PLACEHOLDER: &str = "%%";

/// One probe as the transport measured it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Probe {
    pub elapsed_ms: u64,
    pub timed_out: bool,
}

/// What a send returned: the measurement and whatever the transport keeps as
/// evidence (the request and response, for an issue).
#[derive(Clone, Debug)]
pub struct Sent<E> {
    pub probe: Probe,
    pub evidence: E,
}

/// Sends one probe. `None` means the scan was stopped, or that nothing can be
/// measured on the target now, which ends the check as a stop does.
pub trait TimedSend {
    type Evidence;
    fn send(&mut self, payload: &str, timeout: Duration) -> Option<Sent<Self::Evidence>>;

    /// Whether `payload` may delay the answer and is worth a measurement with
    /// [`TimedSend::send`]; `None` when the scan was stopped. A transport
    /// that can look without holding up other requests does so here, and says
    /// no only when the answer came and was not `late`, which judges the time
    /// by itself and not against the original request's.
    fn may_delay(
        &mut self,
        _payload: &str,
        _timeout: Duration,
        _late: &dyn Fn(&Probe) -> bool,
    ) -> Option<bool> {
        Some(true)
    }

    /// The original request's time to measure a delay against, when it took
    /// `baseline_ms` at first. `Miss` when it is not answered in `timeout`.
    fn reference(&mut self, baseline_ms: u64, _timeout: Duration) -> Outcome<u64> {
        Outcome::Hit(baseline_ms)
    }
}

/// A look at `payload`, and when it may delay the answer the time to measure
/// that against. `late` judges a probe against a reference.
pub(super) fn look<S: TimedSend>(
    s: &mut S,
    payload: &str,
    timeout: Duration,
    baseline_ms: u64,
    late: &dyn Fn(&Probe, u64) -> bool,
) -> Outcome<u64> {
    match s.may_delay(payload, timeout, &|probe| late(probe, 0)) {
        None => Outcome::Stopped,
        Some(false) => Outcome::Miss,
        Some(true) => s.reference(baseline_ms, timeout),
    }
}

/// The attack that a payload's test begins with: a look, and the measurement
/// when there may be a delay. `Miss` when it is not `late`.
pub(super) fn first_attack<S: TimedSend>(
    s: &mut S,
    payload: &str,
    timeout: Duration,
    baseline_ms: u64,
    late: &dyn Fn(&Probe, u64) -> bool,
) -> Outcome<Sent<S::Evidence>> {
    let reference_ms = match look(s, payload, timeout, baseline_ms, late) {
        Outcome::Hit(reference_ms) => reference_ms,
        Outcome::Miss => return Outcome::Miss,
        Outcome::Stopped => return Outcome::Stopped,
    };
    match s.send(payload, timeout) {
        None => Outcome::Stopped,
        Some(sent) if late(&sent.probe, reference_ms) => Outcome::Hit(sent),
        Some(_) => Outcome::Miss,
    }
}

/// One side of a schedule: the delay put in the payload and the timeout offset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub delay_s: u32,
    pub timeout_offset_s: u32,
}

/// The control and attack delays. `unit` is the length of one delay-second:
/// one second in a scan; tests shrink it so a loopback server can honour
/// the delay in milliseconds while the payload text keeps the real number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Schedule {
    pub control: Entry,
    pub attack: Entry,
    pub unit: Duration,
}

/// A per-probe timeout outside [0, 1 h] falls back to 60 s (`Ziwr`).
const TIMEOUT_CEILING: Duration = Duration::from_secs(3600);
const TIMEOUT_FALLBACK: Duration = Duration::from_secs(60);

impl Schedule {
    /// SQL and code injection: control 0 s, attack 20 s, timeout 22 s + baseline.
    pub const STANDARD: Schedule = Schedule {
        control: Entry {
            delay_s: 0,
            timeout_offset_s: 22,
        },
        attack: Entry {
            delay_s: 20,
            timeout_offset_s: 22,
        },
        unit: Duration::from_secs(1),
    };
    /// WebProbe extra for a server that caps its sleep below 20 s: control
    /// 0 s, attack 4 s, timeout 8 s + baseline.
    pub const SHORT: Schedule = Schedule {
        control: Entry {
            delay_s: 0,
            timeout_offset_s: 8,
        },
        attack: Entry {
            delay_s: 4,
            timeout_offset_s: 8,
        },
        unit: Duration::from_secs(1),
    };
    /// OS command (ping counts): control 1 s, attack 21 s, timeout 23 s + baseline.
    pub const OS_PING: Schedule = Schedule {
        control: Entry {
            delay_s: 1,
            timeout_offset_s: 23,
        },
        attack: Entry {
            delay_s: 21,
            timeout_offset_s: 23,
        },
        unit: Duration::from_secs(1),
    };

    pub fn with_unit(self, unit: Duration) -> Self {
        Schedule { unit, ..self }
    }

    fn unit_ms(&self) -> u64 {
        self.unit.as_millis() as u64
    }

    /// The attack delay in milliseconds.
    pub fn delay_ms(&self) -> u64 {
        u64::from(self.attack.delay_s) * self.unit_ms()
    }

    /// The timeout for one probe of `entry`.
    pub fn timeout(&self, entry: &Entry, baseline_ms: u64) -> Duration {
        let t = self.unit * entry.timeout_offset_s + Duration::from_millis(baseline_ms);
        if t > TIMEOUT_CEILING {
            TIMEOUT_FALLBACK
        } else {
            t
        }
    }

    /// `Zp0x`: a timed-out attack counts as delayed. Otherwise the attack must
    /// exceed the reference by 0.75 of the delay and exceed the delay less one
    /// delay-second (1000 ms in a scan).
    pub fn delayed(&self, attack: &Probe, reference_ms: u64) -> bool {
        if attack.timed_out {
            return true;
        }
        let delay = self.delay_ms();
        let need = (delay as f64 * 0.75) as u64;
        attack.elapsed_ms.saturating_sub(reference_ms) >= need
            && attack.elapsed_ms > delay.saturating_sub(self.unit_ms())
    }

    /// A timed-out control kills the pair; otherwise the control's own time is
    /// the reference.
    pub fn delayed_vs(&self, attack: &Probe, control: &Probe) -> bool {
        !control.timed_out && self.delayed(attack, control.elapsed_ms)
    }
}

/// `Zw9s.Ze`: bit 1 percent-encodes every character that is not a letter or
/// digit (two lowercase hex digits, the last two when longer); else bit 2
/// puts a NUL first; else the text is unchanged.
pub fn encode(text: &str, flags: u8) -> String {
    if flags & 1 != 0 {
        let mut out = String::with_capacity(text.len() * 3);
        for c in text.chars() {
            if c.is_alphanumeric() {
                out.push(c);
            } else {
                let hex = format!("{:02x}", c as u32);
                out.push('%');
                out.push_str(&hex[hex.len() - 2..]);
            }
        }
        out
    } else if flags & 2 != 0 {
        format!("\0{text}")
    } else {
        text.to_string()
    }
}

/// `Zevt.Zu`: a payload as issue detail shows it: angle brackets escaped
/// and control characters written as `[0x0a]`.
pub fn payload_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            c if (c as u32) < 0x20 => out.push_str(&format!("[0x{:02x}]", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// The payload text sent for one side of the schedule.
pub fn render(template: &str, delay_s: u32, flags: u8) -> String {
    encode(&template.replace(PLACEHOLDER, &delay_s.to_string()), flags)
}

/// Per check: the original request's response time, the number of paired
/// confirmations, and the encoding flags carried over from earlier stages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimingConfig {
    pub baseline_ms: u64,
    pub repeats: usize,
    pub encode_flags: u8,
}

/// Sends the value with the payload appended (`prefix` = the value), or the
/// payload alone (`prefix` = "").
pub struct Placed<'a, S> {
    pub inner: &'a mut S,
    pub prefix: &'a str,
}

impl<S: TimedSend> TimedSend for Placed<'_, S> {
    type Evidence = S::Evidence;
    fn send(&mut self, payload: &str, timeout: Duration) -> Option<Sent<S::Evidence>> {
        self.inner
            .send(&format!("{}{payload}", self.prefix), timeout)
    }
    fn may_delay(
        &mut self,
        payload: &str,
        timeout: Duration,
        late: &dyn Fn(&Probe) -> bool,
    ) -> Option<bool> {
        self.inner
            .may_delay(&format!("{}{payload}", self.prefix), timeout, late)
    }
    fn reference(&mut self, baseline_ms: u64, timeout: Duration) -> Outcome<u64> {
        self.inner.reference(baseline_ms, timeout)
    }
}

/// The outcome of a payload or list test.
#[derive(Clone, Debug)]
pub enum Outcome<T> {
    Hit(T),
    Miss,
    Stopped,
}

/// `Zwj_.ZO`: one attack against the baseline, then `repeats` control/attack
/// pairs. Any failed pair ends the test; the first attack is the evidence.
pub fn test_payload<S: TimedSend>(
    s: &mut S,
    template: &str,
    sched: &Schedule,
    cfg: &TimingConfig,
) -> Outcome<Sent<S::Evidence>> {
    let attack = render(template, sched.attack.delay_s, cfg.encode_flags);
    let control = render(template, sched.control.delay_s, cfg.encode_flags);
    let attack_timeout = sched.timeout(&sched.attack, cfg.baseline_ms);
    let control_timeout = sched.timeout(&sched.control, cfg.baseline_ms);
    let late = |probe: &Probe, reference_ms| sched.delayed(probe, reference_ms);
    let first = match first_attack(s, &attack, attack_timeout, cfg.baseline_ms, &late) {
        Outcome::Hit(first) => first,
        other => return other,
    };
    for _ in 0..cfg.repeats {
        let Some(c) = s.send(&control, control_timeout) else {
            return Outcome::Stopped;
        };
        let Some(a) = s.send(&attack, attack_timeout) else {
            return Outcome::Stopped;
        };
        if !sched.delayed_vs(&a.probe, &c.probe) {
            return Outcome::Miss;
        }
    }
    Outcome::Hit(first)
}

/// `Zwj_.Zl`/`ZP`: test the payloads in order and stop at the first hit that
/// `accept` takes (the caller turns it into an issue; a hit it declines, as
/// Burp's null issue, moves on to the next payload).
pub fn scan_list<'a, S: TimedSend>(
    s: &mut S,
    templates: impl IntoIterator<Item = &'a str>,
    sched: &Schedule,
    cfg: &TimingConfig,
    mut accept: impl FnMut(usize, &Sent<S::Evidence>) -> bool,
) -> Outcome<(usize, Sent<S::Evidence>)> {
    for (i, t) in templates.into_iter().enumerate() {
        match test_payload(s, t, sched, cfg) {
            Outcome::Stopped => return Outcome::Stopped,
            Outcome::Miss => {}
            Outcome::Hit(sent) => {
                if accept(i, &sent) {
                    return Outcome::Hit((i, sent));
                }
            }
        }
    }
    Outcome::Miss
}

pub mod cl0;
pub mod client_desync;
pub mod code;
pub mod os;
pub mod redos;
pub mod smuggling;
pub mod sql;
pub mod sql_heavy;
pub mod ssjs;

#[cfg(test)]
mod tests;
