use super::*;
use crate::scan::timing::{Probe, Schedule, Sent, TimedSend, TimingConfig};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

#[test]
fn applicability_follows_the_value_class() {
    assert!(value_is_integer("5") && value_is_integer("-12") && !value_is_integer("5a"));
    assert!(value_is_date_like("20261210") && value_is_date_like("2026-12-10"));
    assert!(!value_is_date_like("2026/12/10") && !value_is_date_like("abc"));
    let unquoted = MSSQL[0];
    let quoted = MSSQL[1];
    assert!(unquoted.applies("5") && !quoted.applies("5"));
    assert!(!unquoted.applies("apple") && quoted.applies("apple"));
    assert!(unquoted.applies("2026-12-10") && quoted.applies("2026-12-10"));
}

#[test]
fn the_lists_have_burps_sizes_per_speed() {
    let count = |l: &[SqlTimePayload], s| l.iter().filter(|p| p.speed <= s).count();
    for (list, sizes) in [
        (MYSQL, [4, 7, 13]),
        (MSSQL, [4, 6, 10]),
        (POSTGRES, [6, 10, 16]),
    ] {
        let got = [ScanSpeed::Fast, ScanSpeed::Normal, ScanSpeed::Thorough].map(|s| count(list, s));
        assert_eq!(got, sizes);
        assert!(list.iter().all(|p| p.template.contains("%%")));
        // An unquoted payload never starts with a quote. A quoted one does,
        // except the MySQL row whose prefix is a comma: it exists only as the
        // quoted variant.
        assert!(list.iter().all(|p| {
            let q = p.template.starts_with('\'');
            if p.quoted {
                q || (p.db == Db::MySql && p.template.starts_with(','))
            } else {
                !q
            }
        }));
    }
    assert!(MYSQL[0].replace && MYSQL.iter().skip(1).all(|p| !p.replace));
}

#[test]
fn path_folders_and_two_headers_drop_to_fast_unless_thorough() {
    use ScanSpeed::*;
    assert_eq!(point_speed(Normal, true, None), Fast);
    assert_eq!(point_speed(Normal, false, Some("User-Agent")), Fast);
    assert_eq!(point_speed(Normal, false, Some("referer")), Fast);
    assert_eq!(point_speed(Normal, false, Some("X-Forwarded-For")), Normal);
    assert_eq!(point_speed(Thorough, true, Some("Referer")), Thorough);
}

/// A scripted target: delayed by the number after `marker` when the sent
/// text contains it.
struct Db1 {
    marker: &'static str,
    sent: Vec<String>,
}

impl TimedSend for Db1 {
    type Evidence = ();
    fn send(&mut self, payload: &str, _timeout: Duration) -> Option<Sent<()>> {
        self.sent.push(payload.to_string());
        let delay = payload
            .find(self.marker)
            .map(|i| &payload[i + self.marker.len()..])
            .and_then(|rest| rest.split(|c: char| !c.is_ascii_digit()).next())
            .and_then(|n| n.parse::<u64>().ok())
            .unwrap_or(0);
        Some(Sent {
            probe: Probe {
                elapsed_ms: 80 + delay * 1000,
                timed_out: false,
            },
            evidence: (),
        })
    }
}

fn cfg() -> TimingConfig {
    TimingConfig {
        baseline_ms: 80,
        repeats: 2,
        encode_flags: 0,
    }
}

#[test]
fn a_postgres_string_point_is_found_after_the_other_databases_miss() {
    let mut db = Db1 {
        marker: "'||pg_sleep(",
        sent: vec![],
    };
    let out = run_sql_time_check(
        &mut db,
        "apple",
        ScanSpeed::Normal,
        &Schedule::STANDARD,
        &cfg(),
    );
    let Outcome::Hit(hit) = out else {
        panic!("expected a hit")
    };
    assert_eq!(hit.db, Db::Postgres);
    assert_eq!(hit.payload, "'||pg_sleep(20)--");
    // Quoted payloads only on a string: 4 MySQL, 3 MSSQL, then the first
    // PostgreSQL one hits with 1 + 2*2 sends.
    assert_eq!(db.sent.len(), 4 + 3 + 5);
    assert!(
        db.sent.iter().all(|s| s.starts_with("apple")),
        "appended to the value"
    );
}

#[test]
fn the_mysql_replace_payload_stands_alone_on_an_integer_point() {
    let mut db = Db1 {
        marker: "(sleep(",
        sent: vec![],
    };
    let Outcome::Hit(hit) =
        run_sql_time_check(&mut db, "7", ScanSpeed::Fast, &Schedule::STANDARD, &cfg())
    else {
        panic!("expected a hit")
    };
    assert_eq!(hit.db, Db::MySql);
    assert_eq!(db.sent[0], "(select*from(select(sleep(20)))a)");
    assert_eq!(db.sent[1], "(select*from(select(sleep(0)))a)");
}

#[test]
fn a_target_that_never_waits_costs_one_request_per_applicable_payload() {
    let mut db = Db1 {
        marker: "no-such-marker",
        sent: vec![],
    };
    assert!(matches!(
        run_sql_time_check(
            &mut db,
            "apple",
            ScanSpeed::Normal,
            &Schedule::STANDARD,
            &cfg()
        ),
        Outcome::Miss
    ));
    // Quoted payloads at Normal: MySQL 4, MSSQL 3, PostgreSQL 5.
    assert_eq!(db.sent.len(), 4 + 3 + 5);
}

#[test]
fn the_timing_sentence_has_both_forms() {
    assert_eq!(
        timing_sentence(20_113, false, 95, "SQL command"),
        "The application took <b>20113</b> milliseconds to respond to the request, compared with <b>95</b> milliseconds for the original request, indicating that the injected SQL command caused a time delay."
    );
    assert_eq!(
        timing_sentence(0, true, 95, "SQL command"),
        "The application timed out when responding to the request, indicating that the injected SQL command caused a time delay."
    );
}

/// A loopback server that sleeps `n * unit` for `waitfor delay'0:0:n'` in
/// the request line, as a vulnerable SQL Server page would.
fn mssql_server(unit: Duration) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { break };
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).unwrap_or(0);
                let line = String::from_utf8_lossy(&buf[..n])
                    .replace("%27", "'")
                    .replace("%20", " ");
                if let Some(i) = line.find("waitfor delay'0:0:") {
                    let secs: u32 = line[i + 18..]
                        .chars()
                        .take_while(|c| c.is_ascii_digit())
                        .collect::<String>()
                        .parse()
                        .unwrap_or(0);
                    std::thread::sleep(unit * secs);
                }
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            });
        }
    });
    port
}

/// Sends each payload as the `q` query value over a fresh connection.
struct Loopback {
    port: u16,
    sends: usize,
}

impl TimedSend for Loopback {
    type Evidence = ();
    fn send(&mut self, payload: &str, timeout: Duration) -> Option<Sent<()>> {
        self.sends += 1;
        let mut s = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        s.set_read_timeout(Some(timeout)).unwrap();
        let started = Instant::now();
        let q = payload.replace(' ', "%20").replace('\'', "%27");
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

#[test]
fn a_real_delay_on_loopback_is_confirmed_with_a_shrunk_second() {
    let unit = Duration::from_millis(10);
    let port = mssql_server(unit);
    let sched = Schedule::STANDARD.with_unit(unit);
    let mut lb = Loopback { port, sends: 0 };
    let Outcome::Hit(hit) =
        run_sql_time_check(&mut lb, "apple", ScanSpeed::Fast, &sched, &cfg_ms(5))
    else {
        panic!("the delay was not confirmed")
    };
    assert_eq!(hit.db, Db::MsSql);
    assert_eq!(hit.payload, "' waitfor delay'0:0:20'--");
    // A delay that outlasts the probe's timeout counts too, as in Burp:
    // macOS's coarser timers make the 200 ms sleep run past it there.
    assert!(hit.sent.probe.timed_out || hit.sent.probe.elapsed_ms >= 200);
    // MySQL's two quoted Fast payloads miss with one request each.
    assert_eq!(lb.sends, 2 + 1 + 2 * 2);
}

fn cfg_ms(baseline_ms: u64) -> TimingConfig {
    TimingConfig {
        baseline_ms,
        repeats: 2,
        encode_flags: 0,
    }
}
