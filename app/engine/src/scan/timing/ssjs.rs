//! Server-side JavaScript code injection (51467 `Zg_v`; payloads `Ze6i`:
//! `Zm5i`, `Zcvj` with `Zu7z`, `Zesj`, `Zi8w`, `Zr4w`; issue text `Zwux`).
//!
//! Each payload busy-waits in a `new Date()` loop, guarded by a canary
//! variable so a statement evaluated twice waits once. Unlike the other
//! timing families the delay is in milliseconds and every probe gets a new
//! five-character canary. One attack against the baseline, then control/attack
//! pairs.
//!
//! A server that runs JavaScript does so on one thread, so while the payload
//! waits nobody else gets an answer. A page that answers quickly is therefore
//! asked for the short delays of [`SHORT`]; the long ones of [`LONG`] are for
//! a page whose own time could hide those.

use super::{Entry, Outcome, Schedule, Sent, TimedSend, TimingConfig, first_attack};
use crate::scan::ScanSpeed;
use std::time::Duration;

/// A new canary. It stands where a name does: one that began with a digit
/// would be an error in the syntax, and the code would never run.
pub fn random_canary() -> String {
    use crate::scan::active_checks::{rnd_alnum, rnd_lower};
    rnd_lower(1) + &rnd_alnum(4)
}

/// The canary placeholder in a payload template.
pub const CANARY: &str = "$$";
/// The delay placeholder (milliseconds here).
pub const DELAY: &str = "%%";

/// `Zm5i`: appended in a double-quoted context, Thorough only.
pub const DOUBLE: &str = "\"+(function(){if(typeof $$==='undefined'){var a=new Date();do{var b=new Date();}while(b-a<%%);$$=1;}}())+\"";
/// `Zesj`: replaces an integer value.
pub const UNQUOTED: &str = "(function(){if(typeof $$==='undefined'){var a=new Date();do{var b=new Date();}while(b-a<%%);$$=1;}}())";
/// `Zi8w`: appended in a single-quoted context.
pub const SINGLE: &str = "'+(function(){if(typeof $$===\"undefined\"){var a=new Date();do{var b=new Date();}while(b-a<%%);$$=1;}}())+'";
/// `Zr4w`: replaces a JSON value, closing a call and commenting out the rest.
pub const JSON_BREAK: &str =
    "1);if(typeof $$===\"undefined\"){a=new Date();do{b=new Date();}while(b-a<%%);}$$=1;//";
/// `Zu7z`: the member `Zcvj` adds to every object of a JSON value.
pub const WHERE_MEMBER: &str = "\"$where\":\"if(typeof $$==='undefined'){var a=new Date();do{var b=new Date();}while(b-a<%%);$$=1;}\"";

/// The context the issue names (`Zwux`, by the payload's context byte).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JsContext {
    Double,
    Single,
    MongoJson,
    Unquoted,
    Json,
}

impl JsContext {
    pub fn phrase(self) -> &'static str {
        match self {
            JsContext::Double => "a double-quoted context",
            JsContext::Single => "a single-quoted context",
            JsContext::MongoJson => "a JSON object in a MongoDB query",
            JsContext::Unquoted => "an unquoted context",
            JsContext::Json => "a JSON object",
        }
    }
}

/// One payload for one value: the template (canary and delay still to
/// fill), its context, and whether it is appended to the value or replaces it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsPayload {
    pub template: String,
    pub context: JsContext,
    pub append: bool,
}

/// `Zrwg.Zv`: what the scanner knows about the base value. A value is JSON
/// only when it is neither an integer nor date-like.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ValueKind {
    pub integer: bool,
    pub json: bool,
}

impl ValueKind {
    pub fn of(value: &str, sniff_json: impl Fn(&str) -> bool) -> Self {
        let integer = super::sql::value_is_integer(value);
        let date = super::sql::value_is_date_like(value);
        ValueKind {
            integer,
            json: !integer && !date && sniff_json(value),
        }
    }
}

/// `Zu7z.ZP`: the value with [`WHERE_MEMBER`] added before every `}` that
/// is outside a string, after a comma unless the object is empty or the last
/// non-blank character is already a comma. `None` for an empty value.
pub fn add_where(json: &str) -> Option<String> {
    if json.is_empty() {
        return None;
    }
    let c: Vec<char> = json.chars().collect();
    let mut out = String::with_capacity(json.len() * 2);
    let mut i = 0;
    while i < c.len() {
        let ch = c[i];
        if ch == '"' || ch == '\'' {
            out.push(ch);
            i += 1;
            while i < c.len() && (c[i] != ch || c[i - 1] == '\\') {
                out.push(c[i]);
                i += 1;
            }
        } else if ch == '}' {
            if i > 0 {
                let mut k = 1;
                while i > k && c[i - k].is_whitespace() {
                    k += 1;
                }
                if c[i - k] != '{' && c[i - k] != ',' {
                    out.push(',');
                }
            }
            out.push_str(WHERE_MEMBER);
        }
        if i < c.len() {
            out.push(c[i]);
            i += 1;
        }
    }
    Some(out)
}

/// `Ze6i.Zw` with each payload's `ZF`: the payloads tried on a value, in order.
pub fn payloads(value: &str, speed: ScanSpeed, kind: ValueKind) -> Vec<JsPayload> {
    let mut out = Vec::new();
    let mut push = |template: String, context, append| {
        out.push(JsPayload {
            template,
            context,
            append,
        })
    };
    if speed == ScanSpeed::Thorough {
        push(DOUBLE.to_string(), JsContext::Double, true);
    }
    if kind.json
        && let Some(t) = add_where(value)
    {
        push(t, JsContext::MongoJson, false);
    }
    if kind.integer {
        push(UNQUOTED.to_string(), JsContext::Unquoted, false);
    }
    if (speed == ScanSpeed::Fast && !kind.integer) || speed >= ScanSpeed::Normal {
        push(SINGLE.to_string(), JsContext::Single, true);
    }
    if kind.json && speed >= ScanSpeed::Normal {
        push(JSON_BREAK.to_string(), JsContext::Json, false);
    }
    out
}

/// The delays of one payload's test: the first attack, and the pairs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Delays {
    pub first: Schedule,
    pub confirm: Schedule,
}

const fn delays(first: u32, control: u32, attack: u32, timeout: u32) -> Delays {
    Delays {
        first: schedule_of(control, first, timeout),
        confirm: schedule_of(control, attack, timeout),
    }
}

const fn schedule_of(control: u32, attack: u32, timeout_offset_s: u32) -> Schedule {
    Schedule {
        control: Entry {
            delay_s: control,
            timeout_offset_s,
        },
        attack: Entry {
            delay_s: attack,
            timeout_offset_s,
        },
        unit: Duration::from_secs(1),
    }
}

/// `Zg_v.ZQ`, `Zv`, `Zn`, `Zk`: 20 s first, then pairs of 2 s and 22 s.
pub const LONG: Delays = delays(20, 2, 22, 24);
/// 4 s first, then pairs of no delay and 6 s.
pub const SHORT: Delays = delays(4, 0, 6, 10);

/// A page that took longer than this at first is asked for the long delays.
pub const QUICK_MS: u64 = 500;

/// `Zg_v.Zc`: the canary, then the delay in milliseconds. The payload text
/// keeps the real milliseconds when a test shrinks the schedule's unit.
pub fn render(template: &str, canary: &str, delay_s: u32) -> String {
    template
        .replace(CANARY, canary)
        .replace(DELAY, &(u64::from(delay_s) * 1000).to_string())
}

/// A confirmed server-side JavaScript injection.
pub struct JsHit<E> {
    pub context: JsContext,
    /// The first attack's payload as submitted (without the value it was
    /// appended to).
    pub text: String,
    /// The first attack's canary, named in the issue.
    pub canary: String,
    pub sent: Sent<E>,
}

/// `Zg_v.Zw` / `Zo`: each payload in turn; the first that delays against
/// the baseline and then wins `cfg.repeats` pairs is reported. A failed
/// pair moves on to the next payload, after a try with the long delays when it
/// was one of the short: the page's own time may have been in the way.
pub fn run_ssjs_check<S: TimedSend>(
    s: &mut S,
    value: &str,
    list: &[JsPayload],
    cfg: &TimingConfig,
    canary: &mut impl FnMut() -> String,
) -> Outcome<JsHit<S::Evidence>> {
    for p in list {
        let prefix = if p.append { value } else { "" };
        let mut tried = Tried::LostPair;
        if cfg.baseline_ms <= QUICK_MS {
            tried = test_payload(s, prefix, p, &SHORT, cfg, canary);
        }
        if matches!(tried, Tried::LostPair) {
            tried = test_payload(s, prefix, p, &LONG, cfg, canary);
        }
        match tried {
            Tried::Hit(hit) => return Outcome::Hit(hit),
            Tried::Stopped => return Outcome::Stopped,
            Tried::NoDelay | Tried::LostPair => {}
        }
    }
    Outcome::Miss
}

/// What one payload did with one set of delays.
enum Tried<E> {
    Hit(JsHit<E>),
    /// The first attack was not late.
    NoDelay,
    /// It was, and a pair after it did not show the delay.
    LostPair,
    Stopped,
}

fn test_payload<S: TimedSend>(
    s: &mut S,
    prefix: &str,
    p: &JsPayload,
    delays: &Delays,
    cfg: &TimingConfig,
    canary: &mut impl FnMut() -> String,
) -> Tried<S::Evidence> {
    let Delays { first, confirm } = delays;
    let var = canary();
    let text = render(&p.template, &var, first.attack.delay_s);
    let sent = match first_attack(
        s,
        &format!("{prefix}{text}"),
        first.timeout(&first.attack, cfg.baseline_ms),
        cfg.baseline_ms,
        &|probe, reference_ms| first.delayed(probe, reference_ms),
    ) {
        Outcome::Hit(sent) => sent,
        Outcome::Miss => return Tried::NoDelay,
        Outcome::Stopped => return Tried::Stopped,
    };
    for _ in 0..cfg.repeats {
        let mut probe = |side: &Entry| {
            let text = render(&p.template, &canary(), side.delay_s);
            s.send(
                &format!("{prefix}{text}"),
                confirm.timeout(side, cfg.baseline_ms),
            )
        };
        let Some(c) = probe(&confirm.control) else {
            return Tried::Stopped;
        };
        let Some(a) = probe(&confirm.attack) else {
            return Tried::Stopped;
        };
        if !confirm.delayed_vs(&a.probe, &c.probe) {
            return Tried::LostPair;
        }
    }
    Tried::Hit(JsHit {
        context: p.context,
        text,
        canary: var,
        sent,
    })
}

/// `Zwux.Zf`: the issue detail.
pub fn ssjs_detail(
    context: JsContext,
    point_bold: &str,
    point: &str,
    payload: &str,
    timing: &str,
    canary: &str,
) -> String {
    let shown = super::payload_html(payload);
    let submitted = if context == JsContext::MongoJson {
        format!("The name/value pair <b>{shown}</b> was added to the JSON object in the {point}. ")
    } else {
        format!("The payload <b>{shown}</b> was submitted in the {point}. ")
    };
    format!(
        "The {point_bold} appears to be vulnerable to server-side JavaScript code injection attacks. The submitted value appears to be placed into a dynamically evaluated JavaScript statement, within {}.<br><br>{submitted}{timing}<br><br>Please note that to manually reproduce this behavior using the reported request, you will need to change the name of the canary variable, which is currently {}.",
        context.phrase(),
        super::payload_html(canary),
    )
}

#[cfg(test)]
#[path = "ssjs_tests.rs"]
mod tests;
