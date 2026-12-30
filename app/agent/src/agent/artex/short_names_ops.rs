//! The `iis_short_names` tool: whether a server gives away the 8.3 short
//! names of its files and folders, and which. The task's scope is asked
//! before each request, and the task's cancel ends the run.

use serde_json::{Value, json};

use crate::iis_short_names::{self as isn, Control, ShortNameConfig};

use super::model::{ToolCall, ToolSpec};
use super::tools::{ToolCtx, ToolOutcome};

pub fn specs() -> Vec<ToolSpec> {
    let text = |d: &str| json!({"type": "string", "description": d});
    let number = |d: &str| json!({"type": "integer", "description": d});
    vec![
        ToolSpec::new(
            "iis_short_names",
            "IIS short name (8.3, tilde) enumeration of one folder: find out whether the server answers a wildcard pattern differently when a short file name matches it, and if so list the short names (WEBCON~1.BAK, ADMINI~1). Sends many requests for paths that do not exist; each is checked against the scope before it goes.",
            json!({
                "type": "object",
                "properties": {
                    "url": text("the folder to list, such as https://host/ or https://host/app/ (a file's URL means its folder)"),
                    "max_requests": number("request cap (default 10000; 0 for none)"),
                    "threads": number("requests at once, 1 to 32 (default 8)"),
                    "delay_ms": number("wait between the starts of two requests (default 0)"),
                    "rare_chars": {"type": "boolean", "description": "also try $()&!#%'@^`{} in names (default false)"},
                    "max_names": number("stop after this many names (default 500; 0 for no limit)"),
                },
                "required": ["url"],
            }),
        )
        .sends(),
    ]
}

fn run(ctx: &mut ToolCtx<'_>, args: &Value) -> ToolOutcome {
    let Some(url) = args.get("url").and_then(Value::as_str) else {
        return ToolOutcome::err("iis_short_names needs url".into());
    };
    let number = |name: &str| args.get(name).and_then(Value::as_u64);
    let defaults = ShortNameConfig::default();
    let cfg = ShortNameConfig {
        threads: number("threads").map_or(defaults.threads, |n| n.clamp(1, 32) as usize),
        max_requests: number("max_requests").map_or(defaults.max_requests, |n| n as usize),
        delay: std::time::Duration::from_millis(number("delay_ms").unwrap_or(0).min(60_000)),
        rare_chars: args["rare_chars"].as_bool().unwrap_or(false),
        max_names: number("max_names").map_or(defaults.max_names, |n| n as usize),
    };
    let scope = ctx.scope;
    let gate = |url: &str| scope.admits_found(url);
    let control = Control::with_stop(ctx.cancel.clone());
    match isn::run_on(ctx.shared.clone(), url, &cfg, &gate, &control) {
        Ok(done) => {
            let mut out = ToolOutcome::ok(
                json!({
                    "summary": isn::summary(&done),
                    "vulnerable": done.detection.is_some(),
                    "detection": done.detection,
                    "names": done.names,
                    "requests_sent": done.sent,
                    "requests_failed": done.failed,
                    "stopped": done.stopped,
                })
                .to_string(),
            );
            out.sends = u32::try_from(done.sent).unwrap_or(u32::MAX);
            out
        }
        Err(e) => ToolOutcome::err(e.to_string()),
    }
}

/// Handle one of [`specs`]' tools; `None` means another module owns the name.
pub fn execute(ctx: &mut ToolCtx<'_>, call: &ToolCall) -> Option<ToolOutcome> {
    (call.name == "iis_short_names").then(|| run(ctx, &call.args))
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::net::Shared;

    fn call(shared: &Arc<Shared>, origins: &[String], args: Value) -> (bool, Value) {
        let out = super::super::catalog::call(
            shared,
            1,
            "test",
            "goal",
            origins,
            "iis_short_names",
            args,
        );
        let content = out["content"].as_str().unwrap_or_default().to_string();
        (
            out["ok"] == true,
            serde_json::from_str(&content).unwrap_or(Value::String(content)),
        )
    }

    /// A server on 127.0.0.1 that answers 404 when a wildcard pattern
    /// under `/files/` matches one of three short names and 400 when it
    /// matches none, as IIS does. It counts what it is asked.
    fn server() -> (u16, Arc<AtomicUsize>) {
        const SHORT: [&str; 3] = ["WEBCON~1.BAK", "ADMINI~1", "SECRET~1.TXT"];
        fn wild(p: &[u8], n: &[u8]) -> bool {
            match p.split_first() {
                None => n.is_empty(),
                Some((b'*', rest)) => (0..=n.len()).any(|i| wild(rest, &n[i..])),
                Some((b'?', rest)) => !n.is_empty() && wild(rest, &n[1..]),
                Some((c, rest)) => n.first() == Some(c) && wild(rest, &n[1..]),
            }
        }
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let asked = Arc::new(AtomicUsize::new(0));
        let count = asked.clone();
        webprobe_support::util::spawn_named("short-names-lab", move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { continue };
                let count = count.clone();
                webprobe_support::util::spawn_named("short-names-lab-conn", move || {
                    let mut request = Vec::new();
                    let mut buf = [0u8; 4096];
                    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                        match s.read(&mut buf) {
                            Ok(0) | Err(_) => return,
                            Ok(n) => request.extend_from_slice(&buf[..n]),
                        }
                    }
                    count.fetch_add(1, Ordering::SeqCst);
                    let text = String::from_utf8_lossy(&request).into_owned();
                    let target = text.split_whitespace().nth(1).unwrap_or("");
                    let path = webprobe_support::util::url_decode(target).to_ascii_uppercase();
                    let pattern = path
                        .strip_prefix("/FILES/")
                        .and_then(|rest| rest.split('/').next())
                        .unwrap_or("");
                    let asks =
                        pattern.contains('~') && (pattern.contains('*') || pattern.contains('?'));
                    let matched = SHORT.iter().any(|n| wild(pattern.as_bytes(), n.as_bytes()));
                    let status = if asks && !matched {
                        "400 Bad Request"
                    } else {
                        "404 Not Found"
                    };
                    let _ = s.write_all(
                        format!(
                            "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                        .as_bytes(),
                    );
                });
            }
        });
        (port, asked)
    }

    #[test]
    fn a_loopback_server_s_short_names_are_listed_within_the_task_s_scope() {
        let (port, asked) = server();
        let shared = Shared::in_memory();
        let origins = vec![format!("http://127.0.0.1:{port}/")];
        let url = format!("http://127.0.0.1:{port}/files/");
        let (ok, out) = call(&shared, &origins, json!({"url": url}));
        assert!(ok, "{out}");
        assert_eq!(out["vulnerable"], true);
        let names: Vec<&str> = out["names"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["ADMINI~1", "SECRET~1.TXT", "WEBCON~1.BAK"]);
        assert_eq!(out["names"][2]["path"], "/files/WEBCON~1.BAK");
        assert_eq!(out["detection"]["match_status"], 404);
        assert_eq!(out["detection"]["no_match_status"], 400);
        // A busy machine can lose a request on its way; the run counts it.
        let count = |field: &str| out[field].as_u64().unwrap() as usize;
        let (sent, failed) = (count("requests_sent"), count("requests_failed"));
        let arrived = asked.load(Ordering::SeqCst);
        assert!(
            (sent - failed..=sent).contains(&arrived),
            "{arrived} of {sent} arrived, {failed} failed"
        );
        assert!(
            out["summary"]
                .as_str()
                .unwrap()
                .starts_with("IIS short names are given away")
        );

        // The root of the same server shows nothing.
        let root = format!("http://127.0.0.1:{port}/");
        let (ok, out) = call(&shared, &origins, json!({"url": root, "max_requests": 500}));
        assert!(ok, "{out}");
        assert_eq!(out["vulnerable"], false);
        assert_eq!(out["names"], json!([]));

        // A cap ends the run and says so.
        let before = asked.load(Ordering::SeqCst);
        let (ok, out) = call(&shared, &origins, json!({"url": url, "max_requests": 30}));
        assert!(ok, "{out}");
        assert_eq!(out["requests_sent"], 30);
        assert_eq!(out["stopped"], "Request cap of 30 reached");
        assert_eq!(asked.load(Ordering::SeqCst) - before, 30);

        // Outside the task's scope nothing is sent.
        let before = asked.load(Ordering::SeqCst);
        let elsewhere = vec!["http://127.0.0.1:1/".to_string()];
        let (ok, out) = call(&shared, &elsewhere, json!({"url": url}));
        assert!(!ok);
        assert!(out.as_str().unwrap().ends_with("is out of scope"), "{out}");
        assert_eq!(asked.load(Ordering::SeqCst), before);
        let (ok, out) = call(&shared, &origins, json!({}));
        assert!(!ok && out == "iis_short_names needs url");
    }
}
