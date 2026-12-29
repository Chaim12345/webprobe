//! Limit-overrun race conditions (WebProbe's own check).
//!
//! For a state-changing request with a parameter whose fresh value is
//! "used up" by one request (the first answer differs from a repeat with
//! the same value, and repeats agree), a synchronised burst with another
//! fresh value should still succeed once. Two or more first-use answers in
//! the burst mean the check and the update are not atomic.

use super::*;

/// Burst size.
const BURST: usize = 10;

/// `req` with query or form parameter `name` set to `value`.
fn with_param(req: &str, name: &str, value: &str, in_body: bool) -> String {
    let (head, body) = req.split_once("\r\n\r\n").unwrap_or((req, ""));
    let set = |q: &str| {
        q.split('&')
            .map(|p| match p.split_once('=') {
                Some((n, _)) if n == name => format!("{n}={value}"),
                _ => p.to_string(),
            })
            .collect::<Vec<_>>()
            .join("&")
    };
    if in_body {
        let body = set(body);
        let head = head
            .split("\r\n")
            .map(|l| {
                if l.to_ascii_lowercase().starts_with("content-length:") {
                    format!("Content-Length: {}", body.len())
                } else {
                    l.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("\r\n");
        return format!("{head}\r\n\r\n{body}");
    }
    let mut lines: Vec<String> = head.split("\r\n").map(str::to_string).collect();
    let mut it = lines[0].splitn(3, ' ');
    let (m, t, v) = (
        it.next().unwrap_or(""),
        it.next().unwrap_or(""),
        it.next().unwrap_or(""),
    );
    let (path, q) = t.split_once('?').unwrap_or((t, ""));
    lines[0] = format!("{m} {path}?{} {v}", set(q));
    format!("{}\r\n\r\n{body}", lines.join("\r\n"))
}

/// The parameters a race probe may vary: query parameters, then form body
/// parameters (`true`), at most three.
fn params(req: &str) -> Vec<(String, bool)> {
    let mut out = Vec::new();
    let target = req.split(' ').nth(1).unwrap_or("");
    if let Some((_, q)) = target.split_once('?') {
        out.extend(
            q.split('&')
                .filter_map(|p| p.split_once('='))
                .filter(|(n, _)| !n.is_empty())
                .map(|(n, _)| (n.to_string(), false)),
        );
    }
    let form = req
        .split("\r\n\r\n")
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
        .contains("application/x-www-form-urlencoded");
    if form && let Some((_, body)) = req.split_once("\r\n\r\n") {
        out.extend(
            body.split('&')
                .filter_map(|p| p.split_once('='))
                .filter(|(n, _)| !n.is_empty())
                .map(|(n, _)| (n.to_string(), true)),
        );
    }
    out.truncate(3);
    out
}

/// An answer's class: its status and its body with the probe value blanked.
fn class(resp: &[u8], value: &str) -> (u16, String) {
    let (status, body) = status_body(resp);
    (status, String::from_utf8_lossy(body).replace(value, "§"))
}

/// Sends a synchronised group; one answer per request.
type Burst<'a> = dyn FnMut(&[String]) -> Vec<Option<Vec<u8>>> + 'a;
/// Requests and their answers.
type Exchanges = Vec<(String, Vec<u8>)>;

/// The probe for one parameter. `send` sends one request; `burst` sends a
/// synchronised group. Returns how many first-use answers the burst got and
/// the evidence requests.
fn probe(
    req: &str,
    name: &str,
    in_body: bool,
    rnd: &mut dyn FnMut() -> String,
    send: &mut dyn FnMut(&str) -> Option<Vec<u8>>,
    burst: &mut Burst,
) -> Option<(usize, String, Exchanges)> {
    let v = rnd();
    let q = with_param(req, name, &v, in_body);
    let first = send(&q)?;
    let second = send(&q)?;
    let third = send(&q)?;
    let (fc, sc) = (class(&first, &v), class(&second, &v));
    if fc == sc || class(&third, &v) != sc {
        return None;
    }
    // Another fresh value has to go the same way: a page may differ because
    // something else on it changed meanwhile.
    let v2 = rnd();
    let q2 = with_param(req, name, &v2, in_body);
    if class(&send(&q2)?, &v2) != fc || class(&send(&q2)?, &v2) != sc {
        return None;
    }
    let mut best = 0;
    for _ in 0..2 {
        let w = rnd();
        let group: Vec<String> = (0..BURST)
            .map(|_| with_param(req, name, &w, in_body))
            .collect();
        let wins = burst(&group)
            .iter()
            .flatten()
            .filter(|r| class(r, &w) == fc)
            .count();
        // By now the value is used up.
        if wins < 2 || class(&send(&group[0])?, &w) != sc {
            return None;
        }
        best = best.max(wins);
    }
    Some((best, v, vec![(q.clone(), first), (q, second)]))
}

/// Race condition (single-packet attack, extra checks): POST, PUT, PATCH
/// and DELETE requests with a parameter whose fresh value one request uses
/// up.
pub struct RaceCondition;

impl RequestCheck for RaceCondition {
    fn id(&self) -> &'static str {
        "active.race-condition"
    }
    fn issue(&self) -> &'static str {
        "Race condition (single-packet)"
    }
    fn scope(&self) -> Scope {
        Scope::Request
    }
    fn run(&self, cx: &ScanCtx) {
        if cx.stopped()
            || cx.needs_steps()
            || !cx.runs(self.issue())
            || !crate::scan_config::run_extra_checks(&cx.shared)
            || !matches!(
                cx.entry.method.to_ascii_uppercase().as_str(),
                "POST" | "PUT" | "PATCH" | "DELETE"
            )
        {
            return;
        }
        for (name, in_body) in params(&cx.req) {
            if cx.stopped() {
                return;
            }
            let mut rnd = || format!("wp{}", rnd_letters(10).to_ascii_lowercase());
            let mut send = |raw: &str| burp_send(cx, raw.as_bytes());
            let mut burst = |group: &[String]| {
                if cx.stopped() {
                    return Vec::new();
                }
                let bytes: Vec<Vec<u8>> = group.iter().map(|r| r.as_bytes().to_vec()).collect();
                crate::net::send_burst(
                    &cx.shared,
                    cx.entry.https,
                    &cx.host,
                    cx.port,
                    &bytes,
                    std::time::Duration::from_secs(10),
                )
            };
            let Some((wins, value, ev)) =
                probe(&cx.req, &name, in_body, &mut rnd, &mut send, &mut burst)
            else {
                continue;
            };
            let h = util::html_encode;
            let detail = format!(
                "The <b>{}</b> parameter takes a value that one request uses up: sent once with the fresh value <b>{}</b>, the request got one answer, and sent again with the same value it got a different one, as it did on a third try.<br><br>{BURST} requests sent together with another fresh value got the first-use answer {wins} times, in two separate bursts. The application checks and records the value's use in separate steps, so concurrent requests can each pass the check: for example, redeeming a single-use code, spending a balance or claiming a limited resource more than once.",
                h(&name),
                h(&value)
            );
            let ev = ev
                .iter()
                .map(|(q, r)| ScanEvidence::new(q.as_bytes(), Some(r)))
                .collect();
            let mut i = mk("high", self.issue(), &cx.entry, detail).with_evidence(ev);
            i.confidence = "Firm".into();
            cx.report(vec![i]);
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn answer(ok: bool, v: &str) -> Vec<u8> {
        if ok {
            format!("HTTP/1.1 200 OK\r\n\r\n{{\"coupon\":\"{v}\",\"redeemed\":true}}").into_bytes()
        } else {
            format!("HTTP/1.1 409 Conflict\r\n\r\n{{\"coupon\":\"{v}\",\"error\":\"used\"}}")
                .into_bytes()
        }
    }

    fn coupon(req: &str) -> String {
        req.split("coupon=")
            .nth(1)
            .unwrap()
            .split([' ', '&'])
            .next()
            .unwrap()
            .to_string()
    }

    const REQ: &str =
        "POST /redeem?coupon=welcome HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\n\r\n";

    fn run(racy: bool) -> Option<usize> {
        let used = std::cell::RefCell::new(HashSet::new());
        let mut n = 0;
        let mut rnd = || {
            n += 1;
            format!("c{n}")
        };
        let mut send = |r: &str| {
            let c = coupon(r);
            Some(answer(used.borrow_mut().insert(c.clone()), &c))
        };
        let mut burst = |g: &[String]| {
            g.iter()
                .enumerate()
                .map(|(i, r)| {
                    let c = coupon(r);
                    // Racy: every member passes the check; safe: only the first.
                    let fresh = used.borrow_mut().insert(c.clone());
                    Some(answer(fresh || (racy && i < 5), &c))
                })
                .collect()
        };
        probe(REQ, "coupon", false, &mut rnd, &mut send, &mut burst).map(|(w, ..)| w)
    }

    #[test]
    fn a_check_then_set_redemption_is_found() {
        assert_eq!(run(true), Some(5));
    }

    #[test]
    fn an_atomic_redemption_is_not() {
        assert_eq!(run(false), None);
    }

    #[test]
    fn a_page_that_changes_by_itself_is_not_a_race() {
        // As NodeGoat's list of benefits: the answer shows another row too,
        // which other requests set back and forth.
        let asked = std::cell::Cell::new(0);
        let page = |text: &str| format!("HTTP/1.1 200 OK\r\n\r\n{text}").into_bytes();
        for turns in [vec![1, 3], vec![1, 4, 6, 8]] {
            asked.set(0);
            let row = || {
                if turns.iter().filter(|t| **t <= asked.get()).count() % 2 == 1 {
                    "b"
                } else {
                    "a"
                }
            };
            let mut n = 0;
            let mut rnd = || {
                n += 1;
                format!("c{n}")
            };
            let mut send = |_: &str| {
                let answer = page(row());
                asked.set(asked.get() + 1);
                Some(answer)
            };
            let mut burst = |g: &[String]| g.iter().map(|_| Some(page("a"))).collect();
            assert!(probe(REQ, "coupon", false, &mut rnd, &mut send, &mut burst).is_none());
        }
    }

    #[test]
    fn parameters_come_from_the_query_and_a_form_body() {
        let req = "POST /r?a=1&b=2 HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nc=3";
        assert_eq!(
            params(req),
            vec![("a".into(), false), ("b".into(), false), ("c".into(), true)]
        );
        assert!(
            with_param(req, "c", "zz", true)
                .ends_with("Content-Type: application/x-www-form-urlencoded\r\n\r\nc=zz")
        );
        assert!(with_param(req, "b", "zz", false).starts_with("POST /r?a=1&b=zz HTTP/1.1"));
    }
}
