//! Mass assignment (WebProbe extra technique for Burp's "Broken access
//! control" issue type, run only with "WebProbe extra checks" on).
//!
//! An update that binds every field it is sent lets a caller set fields the
//! server manages, such as a role. For a JSON object sent with POST, PUT or
//! PATCH, the same URL is read with GET; each privilege-like string field
//! the GET answer names, and the update did not send, is set to a random
//! value in one more update, then read back. A field that now holds the
//! random value was bound from the request. The original value is written
//! back straight away, also when the scan has been stopped meanwhile. For a
//! POST that creates an object see `mass_assignment_new`.

use super::*;

/// Field names a caller is not meant to set.
pub(super) const PRIVILEGED: &[&str] = &[
    "role",
    "roles",
    "admin",
    "is_admin",
    "isadmin",
    "group",
    "permission",
    "permissions",
    "privilege",
    "privileges",
    "access_level",
    "accesslevel",
    "level",
    "tier",
    "plan",
    "account_type",
    "accounttype",
    "user_type",
    "usertype",
    "status",
    "verified",
];

/// At most this many fields are tried on one request.
const MAX_FIELDS: usize = 3;

pub struct MassAssignment;

fn json_object(resp: &[u8]) -> Option<serde_json::Map<String, serde_json::Value>> {
    let p = util::parse_http(resp);
    let status: u16 = p.status.trim().parse().unwrap_or(0);
    if !(200..300).contains(&status) {
        return None;
    }
    match serde_json::from_slice(&resp[p.head_len.min(resp.len())..]).ok()? {
        serde_json::Value::Object(o) => Some(o),
        _ => None,
    }
}

/// The request rewritten as a GET of the same URL, without a body.
pub(crate) fn as_get(req: &str) -> Option<String> {
    let head_end = req.find("\r\n\r\n")?;
    let head = &req[..head_end];
    let (line, rest) = head.split_once("\r\n").unwrap_or((head, ""));
    let mut parts = line.splitn(2, ' ');
    let (_method, tail) = (parts.next()?, parts.next()?);
    let headers: Vec<&str> = rest
        .split("\r\n")
        .filter(|h| {
            let n = h.split(':').next().unwrap_or("").trim();
            !(n.eq_ignore_ascii_case("content-length")
                || n.eq_ignore_ascii_case("content-type")
                || n.eq_ignore_ascii_case("transfer-encoding"))
        })
        .collect();
    let mut out = format!("GET {tail}");
    for h in headers.iter().filter(|h| !h.is_empty()) {
        out.push_str("\r\n");
        out.push_str(h);
    }
    out.push_str("\r\n\r\n");
    Some(out)
}

/// The privilege-like string fields of `read` that `sent` does not hold.
pub(crate) fn candidate_fields(
    read: &serde_json::Map<String, serde_json::Value>,
    sent: &serde_json::Map<String, serde_json::Value>,
) -> Vec<(String, String)> {
    read.iter()
        .filter(|(k, _)| !sent.contains_key(*k))
        .filter(|(k, _)| PRIVILEGED.contains(&k.to_ascii_lowercase().as_str()))
        .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
        .take(MAX_FIELDS)
        .collect()
}

impl RequestCheck for MassAssignment {
    fn id(&self) -> &'static str {
        "active.mass-assignment"
    }
    fn issue(&self) -> &'static str {
        "Broken access control"
    }
    fn scope(&self) -> Scope {
        Scope::Request
    }
    fn run(&self, cx: &ScanCtx) {
        if cx.stopped()
            || !crate::scan_config::run_extra_checks(&cx.shared)
            || !cx.runs(self.issue())
            || cx.baseline.raw.is_empty()
        {
            return;
        }
        let method = cx.req.split_whitespace().next().unwrap_or("");
        if !["POST", "PUT", "PATCH"]
            .iter()
            .any(|m| method.eq_ignore_ascii_case(m))
        {
            return;
        }
        let body = cx
            .req
            .find("\r\n\r\n")
            .map(|i| &cx.req[i + 4..])
            .unwrap_or("");
        let Ok(serde_json::Value::Object(sent)) = serde_json::from_str::<serde_json::Value>(body)
        else {
            return;
        };
        if method.eq_ignore_ascii_case("POST") {
            super::mass_assignment_new::run(cx, &sent);
        }
        if json_object(&cx.baseline.raw).is_none() {
            return;
        }
        let Some(get) = as_get(&cx.req) else { return };
        let Some(read) = cx.send(get.as_bytes()).as_deref().and_then(json_object) else {
            return;
        };
        let rec = Recorder::default();
        for (field, original) in candidate_fields(&read, &sent) {
            if cx.stopped() {
                return;
            }
            let probe = format!("zq{}", rnd_letters(8));
            let with = |value: &str| {
                let mut m = sent.clone();
                m.insert(field.clone(), serde_json::Value::String(value.to_string()));
                crate::scan::with_body(&cx.req, &serde_json::Value::Object(m).to_string())
            };
            let update = with(&probe);
            let key = format!("{field}={probe}");
            let put_back = || {
                cx.restore(with(&original).as_bytes())
                    .is_some_and(|r| util::parse_http(&r).status.starts_with('2'))
            };
            let sent = cx.exchange(update.as_bytes());
            rec.note(&key, update.as_bytes(), sent.resp.as_deref());
            if sent.resp.is_none() {
                // A send that failed on the way may have arrived; one that a
                // stop held back has no error.
                if sent.error.is_some() {
                    put_back();
                }
                return;
            }
            let after = rec
                .send(cx, &format!("{key} read"), get.as_bytes())
                .as_deref()
                .and_then(json_object);
            let now = after
                .as_ref()
                .and_then(|o| o.get(&field))
                .and_then(|v| v.as_str());
            // Put the original value back before anything else, unless it is
            // known to be there still.
            let restored = now == Some(original.as_str()) || put_back();
            if now != Some(probe.as_str()) {
                continue;
            }
            let detail = format!(
                "The application appears to bind every field of the JSON object it is sent. A GET of the same URL names the field <b>{}</b> (value <b>{}</b>), which the original request did not send. The request was repeated with that field set to <b>{}</b>, and a following GET returned the new value, so a caller can set a field the server is meant to manage (mass assignment). {} You should review which fields this operation binds from the request.",
                util::html_encode(&field),
                util::html_encode(&original),
                util::html_encode(&probe),
                if restored {
                    "The original value was written back afterwards."
                } else {
                    "Writing the original value back did not succeed: check the field and correct it by hand."
                },
            );
            let mut issue = mk("high", self.issue(), &cx.entry, detail);
            issue.confidence = "Firm".into();
            cx.report(vec![issue.with_evidence(evidence([
                rec.last(&key),
                rec.last(&format!("{key} read")),
            ]))]);
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    use webprobe_support::sync::Mutex;

    /// An API that binds every field. The scan is stopped while it answers
    /// the `at`th request, 0 for never. Returns the role the target is left
    /// with, the requests it got and the issues raised.
    fn stopped_at(
        at: usize,
    ) -> (
        String,
        Vec<String>,
        Vec<webprobe_support::issues::ScanIssue>,
    ) {
        let shared = crate::net::Shared::in_memory();
        shared.scan_cfg.extra_checks.store(true, Ordering::SeqCst);
        let role = Arc::new(Mutex::new("user".to_string()));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let (scan, state, log) = (shared.clone(), role.clone(), seen.clone());
        let port = super::super::tests::lab_serve(listener, move |method, _, raw| {
            log.lock().push(method.to_string());
            if method == "PUT"
                && let Some(new) = json_object(
                    format!(
                        "HTTP/1.1 200 OK\r\n\r\n{}",
                        raw.split_once("\r\n\r\n").unwrap().1
                    )
                    .as_bytes(),
                )
                && let Some(new) = new.get("role").and_then(|v| v.as_str())
            {
                *state.lock() = new.to_string();
            }
            if log.lock().len() == at {
                scan.scan.run().stop.store(true, Ordering::SeqCst);
                // As `tasks::cancel` does: this very request is cut off.
                crate::net::abort_scanner_sends(&scan);
            }
            let body = format!("{{\"name\":\"bob\",\"role\":\"{}\"}}", state.lock());
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        });
        let mut cx = super::super::timing_gate_tests::ctx(&shared, port);
        let body = "{\"name\":\"bob\"}";
        cx.req = format!(
            "PUT /api/users/2 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        cx.baseline = Arc::new(Baseline {
            resp: None,
            raw: format!("HTTP/1.1 200 OK\r\n\r\n{body}").into_bytes(),
            body: body.into(),
            elapsed_ms: 0,
        });
        let _tool = crate::net::tool_scope("Scanner");
        MassAssignment.run(&cx);
        let left = role.lock().clone();
        let seen = seen.lock().clone();
        let issues = shared.issues.lock().iter().cloned().collect();
        (left, seen, issues)
    }

    /// #1837: a stop leaves the field with its own value, whenever it comes.
    #[test]
    fn a_stop_does_not_leave_the_probe_value_behind() {
        // GET, PUT probe, GET, PUT original.
        let (role, seen, issues) = stopped_at(0);
        assert_eq!((role.as_str(), issues.len()), ("user", 1), "{seen:?}");
        assert_eq!(seen, ["GET", "PUT", "GET", "PUT"]);
        assert!(issues[0].detail.contains("was written back afterwards"));

        // Stopped while the probe value was being written.
        let (role, seen, _) = stopped_at(2);
        assert_eq!((role.as_str(), seen.len()), ("user", 3), "{seen:?}");
        // Stopped while it was read back.
        let (role, seen, _) = stopped_at(3);
        assert_eq!((role.as_str(), seen.len()), ("user", 4), "{seen:?}");
        // Stopped before anything was changed: nothing to put back.
        let (role, seen, _) = stopped_at(1);
        assert_eq!((role.as_str(), seen.len()), ("user", 1), "{seen:?}");
    }

    #[test]
    fn a_post_becomes_a_get_without_its_body_headers() {
        let r = "POST /api/users/2 HTTP/1.1\r\nHost: a\r\nContent-Type: application/json\r\nContent-Length: 2\r\nCookie: sid=x\r\n\r\n{}";
        assert_eq!(
            as_get(r).unwrap(),
            "GET /api/users/2 HTTP/1.1\r\nHost: a\r\nCookie: sid=x\r\n\r\n"
        );
    }

    #[test]
    fn only_unsent_privileged_string_fields_are_tried() {
        let read: serde_json::Map<String, serde_json::Value> = serde_json::from_str(
            r#"{"id":2,"username":"bob","email":"b@x","role":"user","admin":false,"nickname":"b"}"#,
        )
        .unwrap();
        let sent: serde_json::Map<String, serde_json::Value> =
            serde_json::from_str(r#"{"username":"bob","email":"b@x"}"#).unwrap();
        assert_eq!(
            candidate_fields(&read, &sent),
            vec![("role".to_string(), "user".to_string())]
        );
    }
}
