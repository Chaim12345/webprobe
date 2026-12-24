use super::*;
use crate::scan::timing::{Probe, Schedule, Sent, TimedSend, TimingConfig};
use std::time::Duration;

#[test]
fn the_list_has_burps_sizes_and_phrases() {
    let n = |s| OS_PING.iter().filter(|p| p.speed <= s).count();
    assert_eq!(
        [
            n(ScanSpeed::Fast),
            n(ScanSpeed::Normal),
            n(ScanSpeed::Thorough)
        ],
        [1, 6, 9]
    );
    assert!(
        OS_PING
            .iter()
            .all(|p| p.template.contains("ping -") && p.template.contains("%%"))
    );
    assert_eq!(OS_PING[0].template.matches("%%").count(), 9);
    assert!(
        OS_PING[0].template.contains("#\\\" |ping"),
        "backslash and double quote"
    );
    assert_eq!(meta_phrase(1), "the pipe character (|)");
    assert_eq!(meta_phrase(OS_PING[5].meta), "backtick characters (`)");
    assert_eq!(meta_phrase(17), "various shell metacharacters");
}

/// Delays by the ping count in seconds when the text has `ping -c N`.
struct Shell {
    sent: Vec<String>,
}

impl TimedSend for Shell {
    type Evidence = ();
    fn send(&mut self, payload: &str, _t: Duration) -> Option<Sent<()>> {
        self.sent.push(payload.to_string());
        let n: u64 = payload
            .find("ping -c ")
            .map(|i| {
                payload[i + 8..]
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect::<String>()
            })
            .and_then(|d| d.parse().ok())
            .unwrap_or(0);
        Some(Sent {
            probe: Probe {
                elapsed_ms: 50 + n * 1000,
                timed_out: false,
            },
            evidence: (),
        })
    }
}

fn cfg() -> TimingConfig {
    TimingConfig {
        baseline_ms: 50,
        repeats: 3,
        encode_flags: 3,
    }
}

#[test]
fn a_shell_that_runs_ping_is_found_with_the_ping_schedule() {
    let mut sh = Shell { sent: vec![] };
    let Outcome::Hit(hit) = run_os_time_check(
        &mut sh,
        "file.txt",
        ScanSpeed::Fast,
        &Schedule::OS_PING,
        &cfg(),
    ) else {
        panic!("expected a hit")
    };
    assert_eq!(hit.payload.meta, 17);
    assert!(hit.text.contains("ping -c 21 127.0.0.1"));
    assert_eq!(sh.sent.len(), 1 + 2 * 3);
    assert!(
        sh.sent[0].starts_with("file.txt|ping -n 21 "),
        "appended, never encoded"
    );
    assert!(
        sh.sent[1].contains("ping -c 1 127.0.0.1"),
        "the control pings once"
    );
}

/// The Normal-speed list as Burp 2026.11.3 sent it for the path filename
/// `item` with a 21 s delay (`timing-spot-check/req2.jsonl`), in order.
#[test]
fn the_normal_list_is_burp_2026_11_3s_byte_for_byte() {
    let sent: Vec<String> = OS_PING
        .iter()
        .filter(|p| p.speed <= ScanSpeed::Normal)
        .map(|p| p.template.replace("%%", "21"))
        .collect();
    assert_eq!(
        sent,
        [
            "|ping -n 21 -w 21 127.0.0.1||ping -c 21 127.0.0.1 #' |ping -n 21 -w 21 127.0.0.1||ping -c 21 127.0.0.1 #\\\" |ping -n 21 -w 21 127.0.0.1||ping -c 21 127.0.0.1",
            "|ping -c 21 127.0.0.1||x",
            "&ping -n 21 -w 21 127.0.0.1&",
            "'|ping -c 21 127.0.0.1 #",
            "\"|ping -n 21 -w 21 127.0.0.1 ||",
            "`ping -c 21 127.0.0.1`",
        ]
    );
}

/// #1831: `storeId=42` reaches a shell as `storeId=london` does. Only the
/// Fast speed leaves numbers out.
#[test]
fn an_integer_value_is_tried_unless_the_speed_is_fast() {
    let run = |speed| {
        let mut sh = Shell { sent: vec![] };
        let out = run_os_time_check(&mut sh, "42", speed, &Schedule::OS_PING, &cfg());
        (matches!(out, Outcome::Hit(_)), sh.sent)
    };
    assert_eq!(run(ScanSpeed::Fast), (false, Vec::new()));
    for speed in [ScanSpeed::Normal, ScanSpeed::Thorough] {
        let (found, sent) = run(speed);
        assert!(found);
        assert!(sent[0].starts_with("42|ping -n 21 "), "after the number");
    }
}

#[test]
fn the_detail_names_the_metacharacter_and_shows_control_characters() {
    let d = os_time_detail(
        "<b>q</b> parameter",
        "q parameter",
        8,
        "\nping -c 21 127.0.0.1\n",
        "T.",
    );
    assert_eq!(
        d,
        "The <b>q</b> parameter appears to be vulnerable to OS command injection attacks. It is possible to use newline characters to inject arbitrary OS commands. The command output does not appear to be returned in the application's responses, however it is possible to inject time delay commands to verify the existence of the vulnerability.<br><br>The payload <b>[0x0a]ping -c 21 127.0.0.1[0x0a]</b> was submitted in the q parameter. T."
    );
}
