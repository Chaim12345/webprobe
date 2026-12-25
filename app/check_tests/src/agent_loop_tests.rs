// Tests of `agent::r#loop::tests` that run real checks, and the helpers they use.

use crate::net::Shared;
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use webprobe_core::agent::journal::{JournalEntry, OutcomeRecord};
use webprobe_core::agent::journal::{TaskSpec, TerminalState};
use webprobe_core::agent::r#loop::*;
use webprobe_core::agent::rails::Budgets;
use webprobe_core::agent::steering::SteeringChannel;
use webprobe_core::ai::{AiError, AiMessage};
use webprobe_core::sync::Mutex;

/// A mock model that replays a fixed script and can poke the
/// steering channel at a chosen turn.
struct Scripted {
    replies: Mutex<VecDeque<String>>,
    seen: Mutex<Vec<String>>,
    calls: Mutex<u32>,
    channel: Option<Arc<SteeringChannel>>,
    steer_at: u32,
    steer_text: String,
    pause_at: u32,
    cancel_at: u32,
}

impl Scripted {
    fn new(replies: Vec<String>) -> Self {
        Self {
            replies: Mutex::new(replies.into()),
            seen: Mutex::new(Vec::new()),
            calls: Mutex::new(0),
            channel: None,
            steer_at: u32::MAX,
            steer_text: String::new(),
            pause_at: u32::MAX,
            cancel_at: u32::MAX,
        }
    }
}

impl Model for Scripted {
    fn complete(&self, messages: &[AiMessage]) -> Result<String, AiError> {
        let mut n = self.calls.lock();
        *n += 1;
        let turn = *n;
        drop(n);
        self.seen.lock().push(
            messages
                .iter()
                .map(|m| m.content.clone())
                .collect::<Vec<_>>()
                .join("\n---\n"),
        );
        if let Some(ch) = &self.channel {
            if turn == self.steer_at {
                ch.steer(self.steer_text.clone());
            }
            if turn == self.pause_at {
                ch.pause();
            }
            if turn == self.cancel_at {
                ch.cancel();
            }
        }
        Ok(self
            .replies
            .lock()
            .pop_front()
            .unwrap_or_else(|| call_json(DONE_TOOL, serde_json::json!({}), "auto-done")))
    }
}

fn call_json(tool: &str, args: serde_json::Value, id: &str) -> String {
    serde_json::json!({"schema": 1, "tool": tool, "args": args, "id": id}).to_string()
}

fn spec(port: u16) -> TaskSpec {
    TaskSpec {
        goal: "test the lab app for reflected XSS and report what you find".into(),
        scope_origins: vec![format!("http://127.0.0.1:{port}/")],
        max_turns: 32,
        max_sends: 16,
        max_response_bytes_total: 1024 * 1024,
        max_response_bytes: 64 * 1024,
        wall_secs: 600,
        max_parse_retries: 3,
        model_endpoint: "http://127.0.0.1:1/unused".into(),
        model_name: "mock".into(),
    }
}

fn task(port: u16, name: &str) -> AgentTask {
    let dir = std::env::temp_dir().join(format!("agent-loop-test-{name}-{}", port));
    std::fs::create_dir_all(&dir).unwrap();
    AgentTask::new(
        1,
        spec(port),
        "proj".into(),
        Budgets::default(),
        dir.join("agent.json"),
        Arc::new(SteeringChannel::new()),
        Arc::new(AtomicBool::new(false)),
    )
}

fn outcomes(task: &AgentTask) -> Vec<&OutcomeRecord> {
    task.journal()
        .entries
        .iter()
        .filter_map(|e| match e {
            JournalEntry::ToolOutcome { outcome, .. } => Some(outcome),
            _ => None,
        })
        .collect()
}

/// #1388: a lab app that answers `n` connections, echoing the
/// request line into an HTML body; the request lines it saw.
fn echo_app(n: usize) -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen2 = seen.clone();
    std::thread::spawn(move || {
        for _ in 0..n {
            let Ok((mut s, _)) = listener.accept() else {
                return;
            };
            let mut req = Vec::new();
            let mut buf = [0u8; 4096];
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                match s.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(k) => req.extend_from_slice(&buf[..k]),
                }
            }
            let line = String::from_utf8_lossy(&req)
                .lines()
                .next()
                .unwrap_or("")
                .to_string();
            seen2.lock().push(line.clone());
            let body = format!("<html>echo {line}</html>");
            let _ = s.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            );
        }
    });
    (port, seen)
}

/// #1388: `intruder.attack` sends one counted request per payload
/// through the one-shot port, flags grep matches and refuses an attack
/// the remaining sends cannot cover; `scanner.passive` reads one of
/// the attack's exchanges without sending.
#[test]
fn intruder_attack_and_passive_scan_run_under_the_rails() {
    crate::test_checks();
    let (port, seen) = echo_app(3);
    let shared = Shared::in_memory();
    let template = format!("GET /?q=§1§ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    let b64 = webprobe_core::util::b64_encode(template.as_bytes());
    let too_many: Vec<String> = (0..20).map(|k| format!("p{k}")).collect();
    let model = Scripted::new(vec![
        call_json(
            "intruder.attack",
            serde_json::json!({"https": false, "host": "127.0.0.1", "port": port,
                "request_b64": b64, "payloads": ["a", "<b>x</b>", "zz"], "grep": "<b>"}),
            "a1",
        ),
        call_json(
            "intruder.attack",
            serde_json::json!({"https": false, "host": "127.0.0.1", "port": port,
                "request_b64": b64, "payloads": too_many}),
            "a2",
        ),
        call_json("scanner.passive", serde_json::json!({"id": 1}), "s1"),
        call_json(DONE_TOOL, serde_json::json!({}), "d"),
    ]);
    let mut t = task(port, "intruder");
    let end = run(&shared, &mut t, &model);
    assert_eq!(end, TerminalState::Done);
    let seen = seen.lock().clone();
    assert_eq!(
        seen,
        [
            "GET /?q=a HTTP/1.1",
            "GET /?q=<b>x</b> HTTP/1.1",
            "GET /?q=zz HTTP/1.1"
        ]
    );
    assert_eq!(t.usage().sends, 3, "three requests, three sends");
    let out = outcomes(&t);
    assert_eq!(out[0].result, "ok", "{}", out[0].context);
    assert_eq!(out[0].sends, Some(3));
    assert_eq!(out[0].history.len(), 3);
    assert_eq!(
        out[0].context.matches("grep match").count(),
        1,
        "{}",
        out[0].context
    );
    // 20 requests do not fit the 13 sends left: refused, nothing sent.
    assert_eq!(out[1].result, "rejected:over_budget", "{}", out[1].context);
    assert_eq!(out[1].sends, Some(0));
    assert!(
        out[2].context.starts_with("scanner.passive on exchange #1"),
        "{}",
        out[2].context
    );
    assert_eq!(out[2].sends, None);
    // Each attack request is in the history, tagged to the task.
    for id in &out[0].history {
        let e = shared.history.get(*id).unwrap();
        assert_eq!(e.note.as_deref(), Some("agent task 1"));
    }
    std::fs::remove_dir_all(t.journal_path.parent().unwrap()).ok();
}
