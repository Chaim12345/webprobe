//! Server-side prototype pollution through a JSON body (WebProbe's own
//! check; Burp raises this issue only from extensions).
//!
//! The non-destructive "json spaces" probe: an Express-style server that
//! merges a request's `__proto__` member into a shared object starts
//! indenting every JSON answer by the number of spaces the member names.
//! The probe sets an unusual count, checks the next answers use exactly it,
//! then sets it back to null and checks the indentation is gone.

use super::*;

/// The indentation of a JSON answer's first member, if it is indented.
fn indent_of(body: &[u8]) -> Option<usize> {
    let text = std::str::from_utf8(body).ok()?.trim_start();
    let rest = text.strip_prefix('{')?.strip_prefix('\n')?;
    let n = rest.chars().take_while(|&c| c == ' ').count();
    (n > 0 && rest[n..].starts_with('"')).then_some(n)
}

/// The request's JSON object body with a `__proto__` member set to `proto`.
fn with_proto(req: &str, proto: serde_json::Value) -> Option<String> {
    let (head, body) = req.split_once("\r\n\r\n")?;
    let serde_json::Value::Object(mut doc) = serde_json::from_str(body).ok()? else {
        return None;
    };
    doc.insert("__proto__".into(), proto);
    let body = serde_json::to_string(&doc).ok()?;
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
    Some(format!("{head}\r\n\r\n{body}"))
}

/// What one run of the probe saw; `None` from [`probe`] means no finding.
#[derive(Debug, PartialEq)]
pub struct PollutionHit {
    pub spaces: usize,
}

/// Why a request has no answer.
#[derive(Clone, Copy, PartialEq)]
enum NoAnswer {
    /// The scan was stopped before it was sent.
    NotSent,
    /// It may have reached the target.
    Lost,
}

/// What a request of the probe is for.
#[derive(Clone, Copy, PartialEq)]
enum For {
    Probe,
    /// Putting the setting back, which a stopped scan still does.
    Restore,
}

type ProbeSend<'a> = dyn FnMut(&str, For) -> Result<Vec<u8>, NoAnswer> + 'a;

/// The probe. `send` returns the answer's body. `spaces` is the unusual
/// indentation to set (3..=29).
fn probe(req: &str, spaces: usize, send: &mut ProbeSend) -> Option<(PollutionHit, Vec<String>)> {
    let before = send(req, For::Probe).ok()?;
    if indent_of(&before).is_some() || serde_json::from_slice::<serde_json::Value>(&before).is_err()
    {
        return None;
    }
    let pollute = with_proto(req, serde_json::json!({ "json spaces": spaces }))?;
    let clean = with_proto(req, serde_json::json!({ "json spaces": null }))?;
    let own = send(&pollute, For::Probe);
    if own == Err(NoAnswer::NotSent) {
        return None;
    }
    let after = own.is_ok().then(|| send(req, For::Probe).ok()).flatten();
    // Always put the setting back, whatever was seen.
    let cleaned = send(&clean, For::Restore).ok();
    let restored = send(req, For::Probe).ok();
    if own.ok().as_deref().and_then(indent_of) != Some(spaces)
        || after.as_deref().and_then(indent_of) != Some(spaces)
        || cleaned.is_none()
        || restored.as_deref().is_none_or(|r| indent_of(r).is_some())
    {
        return None;
    }
    Some((
        PollutionHit { spaces },
        vec![pollute, req.to_string(), clean],
    ))
}

/// Server-side prototype pollution (extra checks): JSON object bodies of
/// POST, PUT and PATCH requests whose answer is JSON.
pub struct ServerSidePrototypePollution;

impl RequestCheck for ServerSidePrototypePollution {
    fn id(&self) -> &'static str {
        "active.server-side-prototype-pollution"
    }
    fn issue(&self) -> &'static str {
        "Server-side prototype pollution"
    }
    fn scope(&self) -> Scope {
        Scope::Request
    }
    fn run(&self, cx: &ScanCtx) {
        if cx.stopped()
            || !cx.runs(self.issue())
            || !crate::scan_config::run_extra_checks(&cx.shared)
            || !matches!(
                cx.entry.method.to_ascii_uppercase().as_str(),
                "POST" | "PUT" | "PATCH"
            )
            || !util::get_header(&cx.parts.headers, "Content-Type")
                .unwrap_or_default()
                .to_ascii_lowercase()
                .contains("json")
            || with_proto(&cx.req, serde_json::Value::Null).is_none()
        {
            return;
        }
        let rec = Recorder::default();
        let mut send = |raw: &str, why: For| -> Result<Vec<u8>, NoAnswer> {
            let (resp, error) = if why == For::Restore {
                (cx.restore(raw.as_bytes()), None)
            } else if cx.stopped() {
                return Err(NoAnswer::NotSent);
            } else {
                let up = cx.exchange(raw.as_bytes());
                (up.resp, up.error)
            };
            rec.note(raw, raw.as_bytes(), resp.as_deref());
            match resp {
                Some(resp) => Ok(status_body(&resp).1.to_vec()),
                None if error.is_some() => Err(NoAnswer::Lost),
                None => Err(NoAnswer::NotSent),
            }
        };
        let spaces = 3 + (util::rnd_id(4).bytes().map(usize::from).sum::<usize>() % 27);
        let Some((hit, reqs)) = probe(&cx.req, spaces, &mut send) else {
            return;
        };
        let detail = format!(
            "The application merges the request's JSON into a shared object without dropping the <b>__proto__</b> member, so a request can change properties of Object.prototype for the whole server process.<br><br>A request with <code>\"__proto__\": {{\"json spaces\": {n}}}</code> made later JSON answers indented by {n} spaces (an Express setting read from the prototype). Setting it back to null removed the indentation.",
            n = hit.spaces
        );
        let ev: Vec<_> = reqs.iter().filter_map(|r| rec.last(r)).collect();
        let mut i = mk("high", self.issue(), &cx.entry, detail).with_evidence(ev);
        i.confidence = "Firm".into();
        cx.report(vec![i]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A merge API: `vulnerable` keeps `__proto__` on a shared setting.
    fn server(vulnerable: bool) -> impl FnMut(&str) -> Option<Vec<u8>> {
        let mut spaces: Option<usize> = None;
        move |req: &str| {
            let body = req.split_once("\r\n\r\n").unwrap().1;
            let doc: serde_json::Value = serde_json::from_str(body).unwrap();
            if vulnerable && let Some(p) = doc.get("__proto__") {
                match &p["json spaces"] {
                    serde_json::Value::Null => spaces = None,
                    v => spaces = v.as_u64().map(|n| n as usize),
                }
            }
            let out = serde_json::json!({"ok": true});
            Some(
                match spaces {
                    Some(n) => {
                        let s = serde_json::to_string_pretty(&out).unwrap();
                        s.replace("\n  ", &format!("\n{}", " ".repeat(n)))
                    }
                    None => serde_json::to_string(&out).unwrap(),
                }
                .into_bytes(),
            )
        }
    }

    const REQ: &str = "POST /p HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\nContent-Length: 12\r\n\r\n{\"name\":\"a\"}";

    #[test]
    fn a_merge_that_keeps_proto_is_found_and_cleaned_up() {
        let mut s = server(true);
        let (hit, _) = probe(REQ, 7, &mut |r, _| s(r).ok_or(NoAnswer::Lost)).unwrap();
        assert_eq!(hit.spaces, 7);
        // The probe left the server as it found it.
        assert_eq!(indent_of(&s(REQ).unwrap()), None);
    }

    /// #1837: a scan stopped while the setting is changed still puts it back.
    #[test]
    fn a_stop_does_not_leave_the_setting_behind() {
        use std::sync::Arc;
        use std::sync::atomic::Ordering;
        use webprobe_support::sync::Mutex;
        // The base request, the probe, then the base request again.
        for stop_at in 1..=3 {
            let shared = crate::net::Shared::in_memory();
            shared.scan_cfg.extra_checks.store(true, Ordering::SeqCst);
            let answer = Arc::new(Mutex::new(server(true)));
            let seen = Arc::new(Mutex::new(0));
            let (scan, target, count) = (shared.clone(), answer.clone(), seen.clone());
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = super::super::tests::lab_serve(listener, move |_, _, raw| {
                let body = String::from_utf8(target.lock()(raw).unwrap()).unwrap();
                *count.lock() += 1;
                if *count.lock() == stop_at {
                    scan.scan.run().stop.store(true, Ordering::SeqCst);
                    // As `tasks::cancel` does: this very request is cut off.
                    crate::net::abort_scanner_sends(&scan);
                }
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
            });
            let mut cx = super::super::timing_gate_tests::ctx(&shared, port);
            cx.entry.method = "POST".into();
            cx.req = REQ.replace("Host: t", &format!("Host: 127.0.0.1:{port}"));
            cx.parts = util::parse_http(cx.req.as_bytes());
            let _tool = crate::net::tool_scope("Scanner");
            ServerSidePrototypePollution.run(&cx);
            assert_eq!(indent_of(&answer.lock()(REQ).unwrap()), None, "{stop_at}");
            // The one request after the stop is the one that puts it back.
            let expected = if stop_at == 1 { 1 } else { stop_at + 1 };
            assert_eq!(*seen.lock(), expected, "stopped at {stop_at}");
        }
    }

    #[test]
    fn a_merge_that_drops_proto_is_not() {
        let mut s = server(false);
        assert!(probe(REQ, 7, &mut |r, _| s(r).ok_or(NoAnswer::Lost)).is_none());
    }

    #[test]
    fn indentation_is_read_from_the_first_member() {
        assert_eq!(indent_of(b"{\n       \"ok\": true\n}"), Some(7));
        assert_eq!(indent_of(b"{\"ok\":true}"), None);
        let r = with_proto(REQ, serde_json::json!({"json spaces": 7})).unwrap();
        assert!(
            r.ends_with("{\"__proto__\":{\"json spaces\":7},\"name\":\"a\"}")
                || r.contains("\"__proto__\""),
            "{r}"
        );
        assert!(r.contains(&format!(
            "Content-Length: {}",
            r.split_once("\r\n\r\n").unwrap().1.len()
        )));
    }
}
