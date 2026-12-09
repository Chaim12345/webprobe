// WebProbe AI: the slot of Burp's AI assistant (Burp AI / "Send to Burp AT").
// Burp's assistant runs on PortSwigger's cloud; WebProbe talks to an
// OpenAI-compatible chat endpoint the user configures (a local model server or
// a hosted API). Nothing is sent until an endpoint is set.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::sync::Mutex;

use crate::net::{self, Shared};
use crate::util;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChatMsg {
    pub role: String,
    pub text: String,
}

pub struct AiChat {
    pub endpoint: String,
    pub model: String,
    pub api_key: String,
    pub input: String,
    pub messages: Arc<Mutex<Vec<ChatMsg>>>,
    pub busy: Arc<AtomicBool>,
}

impl Default for AiChat {
    fn default() -> Self {
        Self {
            endpoint: std::env::var("WEBPROBE_AI_ENDPOINT").unwrap_or_default(),
            model: std::env::var("WEBPROBE_AI_MODEL").unwrap_or_else(|_| "default".into()),
            api_key: std::env::var("WEBPROBE_AI_KEY").unwrap_or_default(),
            input: String::new(),
            messages: Arc::new(Mutex::new(Vec::new())),
            busy: Arc::new(AtomicBool::new(false)),
        }
    }
}

pub const SYSTEM_PROMPT: &str = "You are a web security testing assistant inside an intercepting proxy. Explain HTTP requests and responses, point out security-relevant behaviour, and suggest concrete next tests. Be concise.";

/// The prompt "Send to WebProbe AI" builds from a history item.
pub fn explain_prompt(req: &[u8], resp: Option<&[u8]>) -> String {
    let clip = |b: &[u8]| {
        let s = String::from_utf8_lossy(b);
        if s.len() > 6000 {
            format!(
                "{}\n[... truncated ...]",
                &s[..s
                    .char_indices()
                    .take_while(|(i, _)| *i < 6000)
                    .last()
                    .map(|x| x.0)
                    .unwrap_or(0)]
            )
        } else {
            s.into_owned()
        }
    };
    let mut p = format!(
        "Explain this HTTP exchange and what I should test next.\n\nRequest:\n{}",
        clip(req)
    );
    if let Some(r) = resp {
        p.push_str(&format!("\n\nResponse:\n{}", clip(r)));
    }
    p
}

/// The chat-completions request body.
pub fn request_body(model: &str, history: &[ChatMsg]) -> String {
    let mut msgs = vec![serde_json::json!({"role": "system", "content": SYSTEM_PROMPT})];
    for m in history {
        msgs.push(serde_json::json!({"role": m.role, "content": m.text}));
    }
    serde_json::json!({"model": model, "messages": msgs, "temperature": 0.2}).to_string()
}

/// Why the assistant did not answer. The text is what the chat shows after
/// "[error]".
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AiError {
    /// The response body is not JSON.
    #[error("not JSON: {0}")]
    NotJson(String),
    /// The service answered with an error message.
    #[error("{0}")]
    Service(String),
    #[error("no choices in the response")]
    NoChoices,
    /// The request did not get an answer (connection or TLS failure).
    #[error("{0}")]
    Transport(String),
    /// A non-2xx status, with the service's message or the start of the body.
    #[error("HTTP {status}: {detail}")]
    Http { status: String, detail: String },
}

/// The assistant text of a chat-completions response body.
pub fn parse_reply(body: &str) -> Result<String, AiError> {
    let v: serde_json::Value =
        serde_json::from_str(body).map_err(|e| AiError::NotJson(e.to_string()))?;
    if let Some(t) = v
        .pointer("/choices/0/message/content")
        .and_then(|x| x.as_str())
    {
        return Ok(t.to_string());
    }
    if let Some(e) = v.pointer("/error/message").and_then(|x| x.as_str()) {
        return Err(AiError::Service(e.to_string()));
    }
    Err(AiError::NoChoices)
}

impl AiChat {
    pub fn configured(&self) -> bool {
        self.endpoint.starts_with("http://") || self.endpoint.starts_with("https://")
    }

    /// Append the user's message and fetch the reply on a worker thread.
    pub fn send(&mut self, shared: Arc<Shared>, text: String) {
        if text.trim().is_empty() || self.busy.load(Ordering::SeqCst) {
            return;
        }
        self.messages.lock().push(ChatMsg {
            role: "user".into(),
            text,
        });
        let history = self.messages.lock().clone();
        let (endpoint, model, key) = (
            self.endpoint.clone(),
            self.model.clone(),
            self.api_key.clone(),
        );
        let (msgs, busy) = (Arc::clone(&self.messages), Arc::clone(&self.busy));
        busy.store(true, Ordering::SeqCst);
        crate::util::spawn_contained("ai", move || {
            let reply = complete(&shared, &endpoint, &model, &key, &history);
            let text = match reply {
                Ok(t) => t,
                Err(e) => format!("[error] {e}"),
            };
            msgs.lock().push(ChatMsg {
                role: "assistant".into(),
                text,
            });
            busy.store(false, Ordering::SeqCst);
        });
    }
}

/// A message for the Montoya bridge: role and content, as
/// burp.api.montoya.ai.chat.Message carries them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AiMessage {
    pub role: String,
    pub content: String,
}

/// Prompt options as Montoya's PromptOptions carries them. An unset field
/// is not sent, so the endpoint's own default applies.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct AiOptions {
    pub temperature: Option<f64>,
}

/// The chat-completions body for a Montoya prompt: exactly the messages
/// the extension gave, in order (no WebProbe system prompt), and a
/// temperature only when the options set one.
pub fn prompt_body(model: &str, options: AiOptions, messages: &[AiMessage]) -> String {
    let msgs: Vec<_> = messages
        .iter()
        .map(|m| serde_json::json!({"role": m.role, "content": m.content}))
        .collect();
    let mut v = serde_json::json!({"model": model, "messages": msgs});
    if let Some(t) = options.temperature {
        v["temperature"] = serde_json::json!(t);
    }
    v.to_string()
}

/// F-21: one blocking completion for the Montoya ai().prompt().execute(..)
/// bridge. Montoya's execute is synchronous, so this is too. The bridge
/// checks `AiChat::configured` before calling; the guard here is defense.
pub fn prompt(
    shared: &Shared,
    endpoint: &str,
    model: &str,
    key: &str,
    options: AiOptions,
    messages: &[AiMessage],
) -> Result<String, AiError> {
    if !endpoint.starts_with("http://") && !endpoint.starts_with("https://") {
        return Err(AiError::Transport("AI is not configured".into()));
    }
    perform(shared, endpoint, key, prompt_body(model, options, messages))
}

fn complete(
    shared: &Shared,
    endpoint: &str,
    model: &str,
    key: &str,
    history: &[ChatMsg],
) -> Result<String, AiError> {
    perform(shared, endpoint, key, request_body(model, history))
}

/// POST a chat-completions body and parse the assistant's reply.
fn perform(shared: &Shared, endpoint: &str, key: &str, body: String) -> Result<String, AiError> {
    let https = endpoint.starts_with("https://");
    let rest = endpoint.split_once("://").map(|x| x.1).unwrap_or(endpoint);
    let (authority, base) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].trim_end_matches('/')),
        None => (rest, ""),
    };
    let path = if base.ends_with("/chat/completions") {
        base.to_string()
    } else if base.ends_with("/v1") {
        format!("{base}/chat/completions")
    } else {
        format!("{base}/v1/chat/completions")
    };
    let (host, port) = net::split_h_p(authority, if https { 443 } else { 80 });
    let auth = if key.is_empty() {
        String::new()
    } else {
        format!("Authorization: Bearer {key}\r\n")
    };
    let raw = format!(
        "POST {path} HTTP/1.1\r\nHost: {authority}\r\nContent-Type: application/json\r\nAccept: application/json\r\n{auth}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let up = if https {
        net::send_tls_raw(shared, &host, port, raw.as_bytes())
    } else {
        net::send_raw(shared, &host, port, raw.as_bytes())
    };
    let resp = up
        .resp
        .ok_or_else(|| AiError::Transport(up.error.unwrap_or_else(|| "no response".into())))?;
    let parts = util::parse_http(&resp);
    let mut b = resp[parts.head_len.min(resp.len())..].to_vec();
    let chunked = util::get_header(&parts.headers, "Transfer-Encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);
    if chunked && let Some((d, _)) = crate::codec::decode_chunked(&b) {
        b = d;
    }
    let status = parts
        .first
        .split_whitespace()
        .nth(1)
        .unwrap_or("")
        .to_string();
    let text = String::from_utf8_lossy(&b).into_owned();
    if !status.starts_with('2') {
        return Err(AiError::Http {
            status,
            detail: parse_reply(&text)
                .err()
                .map(|e| e.to_string())
                .unwrap_or_else(|| text.chars().take(300).collect()),
        });
    }
    parse_reply(&text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn body_and_reply_round_trip() {
        let b = request_body(
            "m",
            &[ChatMsg {
                role: "user".into(),
                text: "hi".into(),
            }],
        );
        let v: serde_json::Value = serde_json::from_str(&b).unwrap();
        assert_eq!(v["model"], "m");
        assert_eq!(v["messages"][0]["role"], "system");
        assert_eq!(v["messages"][1]["content"], "hi");
        assert_eq!(
            parse_reply(r#"{"choices":[{"message":{"role":"assistant","content":"ok"}}]}"#)
                .unwrap(),
            "ok"
        );
        assert_eq!(
            parse_reply(r#"{"error":{"message":"bad key"}}"#),
            Err(AiError::Service("bad key".into()))
        );
        assert!(explain_prompt(b"GET / HTTP/1.1", Some(b"HTTP/1.1 200 OK")).contains("Response:"));
    }

    /// Live model: WEBPROBE_AI_ENDPOINT / _MODEL / _KEY. Drives the same path
    /// as the AI tab (AiChat::send on a worker thread, then the reply lands
    /// in the shared message list) with the "Send to WebProbe AI" prompt.
    #[test]
    #[ignore]
    fn live_model_explains_an_exchange() {
        let mut chat = AiChat::default();
        assert!(chat.configured(), "set WEBPROBE_AI_ENDPOINT");
        let shared = Shared::new();
        let prompt = explain_prompt(
            b"GET /rest/products/search?q=apple HTTP/1.1\r\nHost: 127.0.0.1:3001\r\n\r\n",
            Some(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"status\":\"success\",\"data\":[]}"),
        );
        chat.send(shared, prompt);
        let t0 = std::time::Instant::now();
        while chat.busy.load(Ordering::SeqCst) && t0.elapsed() < std::time::Duration::from_secs(180)
        {
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        let msgs = chat.messages.lock().clone();
        eprintln!(
            "MODEL {} REPLY ({:?}):\n{}",
            chat.model,
            t0.elapsed(),
            msgs.last().map(|m| m.text.as_str()).unwrap_or("")
        );
        assert_eq!(msgs.len(), 2);
        assert_eq!(msgs[1].role, "assistant");
        assert!(
            !msgs[1].text.starts_with("[error]") && msgs[1].text.len() > 20,
            "{}",
            msgs[1].text
        );
    }

    /// F-21: a Montoya prompt body carries exactly the extension's
    /// messages in order, with no WebProbe system prompt, and a
    /// temperature only when the options set one.
    #[test]
    fn prompt_body_is_exactly_the_extensions_messages() {
        let msgs = vec![
            AiMessage {
                role: "system".into(),
                content: "you are terse".into(),
            },
            AiMessage {
                role: "user".into(),
                content: "one".into(),
            },
            AiMessage {
                role: "user".into(),
                content: "two".into(),
            },
        ];
        let v: serde_json::Value =
            serde_json::from_str(&prompt_body("m", AiOptions { temperature: None }, &msgs))
                .unwrap();
        assert_eq!(v["model"], "m");
        let arr = v["messages"].as_array().unwrap();
        assert_eq!(arr.len(), 3);
        assert_eq!(arr[0]["role"], "system");
        assert_eq!(arr[2]["content"], "two");
        assert!(v.get("temperature").is_none());
        let with: serde_json::Value = serde_json::from_str(&prompt_body(
            "m",
            AiOptions {
                temperature: Some(0.7),
            },
            &msgs,
        ))
        .unwrap();
        assert_eq!(with["temperature"], 0.7);
    }

    /// F-21: the bridge's completion round-trips against a mock endpoint,
    /// and an unconfigured endpoint is an error, not a request.
    #[test]
    fn prompt_round_trips_and_refuses_when_unconfigured() {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut buf = vec![0u8; 65536];
            let n = s.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            let body = r#"{"choices":[{"message":{"role":"assistant","content":"pong"}}]}"#;
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = tx.send(req);
        });
        let shared = Shared::new();
        let reply = prompt(
            &shared,
            &format!("http://127.0.0.1:{port}"),
            "m",
            "k",
            AiOptions {
                temperature: Some(0.5),
            },
            &[AiMessage {
                role: "user".into(),
                content: "ping".into(),
            }],
        )
        .unwrap();
        assert_eq!(reply, "pong");
        let sent = rx.recv().unwrap();
        assert!(sent.starts_with("POST /v1/chat/completions "), "{sent}");
        let v: serde_json::Value =
            serde_json::from_str(sent.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(v["messages"][0]["content"], "ping");
        assert_eq!(v["temperature"], 0.5);
        let err = prompt(&shared, "", "m", "k", AiOptions::default(), &[]).unwrap_err();
        assert_eq!(err.to_string(), "AI is not configured");
    }

    /// #34: the assistant's failures are typed, and read as they always did.
    #[test]
    fn ai_errors_are_typed_and_keep_their_text() {
        let error = parse_reply("{").unwrap_err();
        assert!(matches!(error, AiError::NotJson(_)));
        assert!(error.to_string().starts_with("not JSON: "));
        assert_eq!(parse_reply("{}"), Err(AiError::NoChoices));
        assert_eq!(
            parse_reply("{}").unwrap_err().to_string(),
            "no choices in the response"
        );
        // A server that answers 401 with a service error message.
        let serve = |status: &'static str, body: &'static str| {
            use std::io::{Read, Write};
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = l.local_addr().unwrap().port();
            std::thread::spawn(move || {
                let (mut s, _) = l.accept().unwrap();
                let mut buf = vec![0u8; 65536];
                let _ = s.read(&mut buf);
                let _ = write!(
                    s,
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            });
            format!("http://127.0.0.1:{port}")
        };
        let chat = [ChatMsg {
            role: "user".into(),
            text: "x".into(),
        }];
        let shared = Shared::new();
        let denied = complete(
            &shared,
            &serve("401 Unauthorized", r#"{"error":{"message":"bad key"}}"#),
            "m",
            "k",
            &chat,
        )
        .unwrap_err();
        assert_eq!(
            denied,
            AiError::Http {
                status: "401".into(),
                detail: "bad key".into()
            }
        );
        assert_eq!(denied.to_string(), "HTTP 401: bad key");
        // Not JSON: the start of the body stands in for the message.
        let plain = complete(
            &shared,
            &serve("502 Bad Gateway", "upstream down"),
            "m",
            "k",
            &chat,
        )
        .unwrap_err();
        assert!(
            matches!(&plain, AiError::Http { status, detail } if status == "502" && detail.starts_with("not JSON")),
            "{plain:?}"
        );
        // Nothing listening: a transport error.
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = closed.local_addr().unwrap().port();
        drop(closed);
        let refused = complete(
            &shared,
            &format!("http://127.0.0.1:{port}"),
            "m",
            "k",
            &chat,
        )
        .unwrap_err();
        assert!(matches!(refused, AiError::Transport(_)), "{refused:?}");
    }

    /// A fake OpenAI-compatible server answers the chat request.
    #[test]
    fn chat_against_a_local_server() {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let t = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut buf = vec![0u8; 65536];
            let n = s.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            let body = r#"{"choices":[{"message":{"content":"It is a GET."}}]}"#;
            write!(s, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
            req
        });
        let shared = Shared::new();
        let r = complete(
            &shared,
            &format!("http://127.0.0.1:{port}"),
            "m",
            "k",
            &[ChatMsg {
                role: "user".into(),
                text: "x".into(),
            }],
        );
        let req = t.join().unwrap();
        assert_eq!(r.unwrap(), "It is a GET.");
        assert!(
            req.starts_with("POST /v1/chat/completions") && req.contains("Authorization: Bearer k"),
            "{req}"
        );
    }
}
