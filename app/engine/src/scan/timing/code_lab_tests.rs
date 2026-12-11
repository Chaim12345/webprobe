//! F-01 lab fixtures: the time-based code injection check against loopback
//! servers that each evaluate one language's sleep syntax inside a
//! single-quoted string, as a vulnerable page in that language would, and a
//! hardened server that never delays. One delay-second is 10 ms, so the
//! labs answer in real time without wall-clock luck.

use super::*;
use crate::scan::timing::{Probe, Schedule, Sent, TimedSend, TimingConfig};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

const UNIT: Duration = Duration::from_millis(10);

/// The seconds a lab sleeps for the decoded value, or 0.
type Eval = fn(&str) -> u32;

fn digits_after(text: &str, marker: &str, close: &str) -> Option<u32> {
    let i = text.find(marker)? + marker.len();
    let n: String = text[i..].chars().take_while(char::is_ascii_digit).collect();
    text[i + n.len()..]
        .starts_with(close)
        .then(|| n.parse().ok())?
}

fn ruby(v: &str) -> u32 {
    digits_after(v, "'+sleep(", ".to_i)+'").unwrap_or(0)
}

fn python(v: &str) -> u32 {
    if !v.contains("'+eval(compile('for x in range(1):") {
        return 0;
    }
    digits_after(v, "time.sleep(", ")").unwrap_or(0)
}

/// PHP's sleep() takes the bare number and the hexdec(dechex()) form.
fn php(v: &str) -> u32 {
    digits_after(v, "'.sleep(hexdec(dechex(", "))).'")
        .or_else(|| digits_after(v, "'.sleep(", ").'"))
        .unwrap_or(0)
}

/// Perl's sleep() takes the bare number and the lc() form.
fn perl(v: &str) -> u32 {
    digits_after(v, "'.sleep(lc(", ")).'")
        .or_else(|| digits_after(v, "'.sleep(", ").'"))
        .unwrap_or(0)
}

/// A language none of the typed variants fits: only the bare form runs.
fn bare_only(v: &str) -> u32 {
    digits_after(v, "'.sleep(", ").'").unwrap_or(0)
}

fn hardened(_: &str) -> u32 {
    0
}

fn decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && let Some(h) = s.get(i + 1..i + 3)
            && let Ok(x) = u8::from_str_radix(h, 16)
        {
            out.push(x);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn lab(eval: Eval) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { break };
            std::thread::spawn(move || {
                let mut buf = [0u8; 8192];
                let n = s.read(&mut buf).unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]);
                let q = head
                    .split_once("?q=")
                    .and_then(|(_, r)| r.split(' ').next())
                    .map(decode)
                    .unwrap_or_default();
                std::thread::sleep(UNIT * eval(&q));
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            });
        }
    });
    port
}

/// Sends each payload as the `q` value, every byte but letters and digits
/// percent-encoded.
struct Loopback {
    port: u16,
    sent: Vec<String>,
}

impl TimedSend for Loopback {
    type Evidence = ();
    fn send(&mut self, payload: &str, timeout: Duration) -> Option<Sent<()>> {
        self.sent.push(payload.to_string());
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
        let mut s = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        s.set_read_timeout(Some(timeout)).unwrap();
        let started = Instant::now();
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

fn scan(eval: Eval) -> (Outcome<CodeTimeHit<()>>, Vec<String>) {
    let mut lb = Loopback {
        port: lab(eval),
        sent: Vec::new(),
    };
    let sched = Schedule::STANDARD.with_unit(UNIT);
    let cfg = TimingConfig {
        baseline_ms: 5,
        repeats: 2,
        encode_flags: 0,
    };
    let out = run_code_time_check(&mut lb, "abc", ScanSpeed::Normal, &sched, &cfg, false);
    (out, lb.sent)
}

#[test]
fn each_language_lab_is_reported_as_its_own_language() {
    for (eval, lang, payload) in [
        (ruby as Eval, Lang::Ruby, "'+sleep(20.to_i)+'"),
        (
            python,
            Lang::Python,
            "'+eval(compile('for x in range(1):\\n import time\\n time.sleep(20)','a','single'))+'",
        ),
        (php, Lang::Php, "'.sleep(hexdec(dechex(20))).'"),
        (perl, Lang::Perl, "'.sleep(lc(20)).'"),
        (bare_only, Lang::Unidentified, "'.sleep(20).'"),
    ] {
        let (out, sent) = scan(eval);
        let Outcome::Hit(hit) = out else {
            panic!("{lang:?}: the lab's delay was not confirmed; sent {sent:?}")
        };
        assert_eq!(hit.payload.lang, lang, "sent {sent:?}");
        assert_eq!(hit.payload.quote, Quote::Single);
        assert_eq!(hit.text, payload);
        assert!(hit.sent.probe.elapsed_ms >= 190, "{lang:?}");
    }
}

#[test]
fn a_hardened_lab_gets_every_normal_payload_once_and_no_issue() {
    let (out, sent) = scan(hardened);
    assert!(matches!(out, Outcome::Miss));
    // Ruby single, Python single, then the interpolated and single-quoted
    // generic payloads: one attack each, no control pairs.
    assert_eq!(sent.len(), 4, "{sent:?}");
    assert!(sent.iter().all(|s| s.starts_with("abc")));
}
