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
    assert!(u.starts_with("The B appears to be vulnerable to code injection attacks. The submitted value appears to be placed into a dynamically evaluated statement, within a double-quoted context. WebProbe was unable"));
    assert_eq!(
        Lang::Unidentified.issue_name(),
        "Unidentified code injection"
    );
}

/// A loopback page that evaluates the `q` value the way `runs` says a
/// language would, sleeping `n * unit` for the payload's delay, and
/// answers at once otherwise. Values are percent-decoded first.
fn code_lab(unit: Duration, runs: fn(&str) -> bool) -> u16 {
    use std::io::{Read, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { break };
            std::thread::spawn(move || {
                let mut buf = [0u8; 8192];
                let n = s.read(&mut buf).unwrap_or(0);
                let line = String::from_utf8_lossy(&buf[..n]).to_string();
                let q = line
                    .split_whitespace()
                    .nth(1)
                    .and_then(|t| t.split_once("q="))
                    .map(|(_, v)| webprobe_support::util::url_decode(v))
                    .unwrap_or_default();
                if runs(&q) {
                    let secs = delay_secs(q.replace("time.sleep(", "sleep(").as_str());
                    std::thread::sleep(unit * secs as u32);
                }
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            });
        }
    });
    port
}

/// Sends each payload, percent-encoded, as the `q` value over a fresh
/// connection and times it on the wall clock.
struct LabSend {
    port: u16,
}

impl TimedSend for LabSend {
    type Evidence = ();
    fn send(&mut self, payload: &str, timeout: Duration) -> Option<Sent<()>> {
        use std::io::{Read, Write};
        let mut s = std::net::TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        s.set_read_timeout(Some(timeout)).unwrap();
        let q: String = payload
            .bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() {
                    (b as char).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect();
        let started = std::time::Instant::now();
        s.write_all(format!("GET /?q={q} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes())
            .unwrap();
        let mut out = Vec::new();
        let timed_out = s.read_to_end(&mut out).is_err() && out.is_empty();
        let elapsed_ms = started.elapsed().as_millis() as u64;
        Some(Sent {
            probe: Probe {
                elapsed_ms: if timed_out { 0 } else { elapsed_ms },
                timed_out,
            },
            evidence: (),
        })
    }
}

fn lab_check(runs: fn(&str) -> bool) -> Outcome<CodeTimeHit<()>> {
    // Long enough that a busy machine's own delays do not pass for one.
    let unit = Duration::from_millis(40);
    let port = code_lab(unit, runs);
    run_code_time_check(
        &mut LabSend { port },
        "abc",
        ScanSpeed::Normal,
        &Schedule::STANDARD.with_unit(unit),
        &TimingConfig {
            baseline_ms: 5,
            repeats: 2,
            encode_flags: 0,
        },
        false,
    )
}

/// #1295: real delays on loopback, with a safe twin. A page that breaks
/// out of a single-quoted Python string runs `time.sleep`; a Perl page
/// runs `sleep` with plain or `lc()` arguments (not Ruby's `.to_i` or
/// PHP's `hexdec`), so the generic hit is narrowed to Perl by its
/// variant; a page that runs nothing is a miss.
#[test]
fn real_delays_find_python_and_perl_and_a_safe_page_is_a_miss() {
    let Outcome::Hit(hit) = lab_check(|q| q.starts_with("abc'+eval(") && q.contains("time.sleep("))
    else {
        panic!("Python was not found")
    };
    assert_eq!(
        (hit.payload.lang, hit.payload.quote),
        (Lang::Python, Quote::Single)
    );
    // A delay that outlasts the probe's timeout counts too, as in Burp:
    // macOS's coarser timers make the 800 ms sleep run past it there.
    assert!(
        hit.sent.probe.timed_out || hit.sent.probe.elapsed_ms >= 800,
        "{:?}",
        hit.sent.probe
    );

    let Outcome::Hit(hit) = lab_check(|q| {
        q.starts_with("abc'.sleep(")
            && !q.contains("time.sleep")
            && !q.contains(".to_i")
            && !q.contains("hexdec")
    }) else {
        panic!("Perl was not found")
    };
    assert_eq!(
        (hit.payload.lang, hit.payload.quote),
        (Lang::Perl, Quote::Single)
    );
    assert_eq!(hit.text, "'.sleep(lc(20)).'");

    assert!(matches!(lab_check(|_| false), Outcome::Miss));
}

/// #1295: Ruby and PHP against a real delaying page too, beside Python and
/// Perl above; each language's twin that evaluates nothing is a miss.
#[test]
fn real_delays_find_ruby_and_php() {
    let Outcome::Hit(hit) = lab_check(|q| q.contains("sleep(") && q.contains(".to_i)")) else {
        panic!("Ruby was not found")
    };
    assert_eq!(hit.payload.lang, Lang::Ruby, "{}", hit.text);
    let Outcome::Hit(hit) =
        lab_check(|q| q.contains("{${sleep(") && !q.contains(".to_i") && !q.contains("lc("))
    else {
        panic!("PHP was not found")
    };
    assert_eq!(hit.payload.lang, Lang::Php, "{}", hit.text);
    assert!(matches!(
        lab_check(|q| q.contains("never-sent")),
        Outcome::Miss
    ));
}
