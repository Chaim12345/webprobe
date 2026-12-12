//! WebProbe AI's transport: the chat-completions POST, its typed errors
//! and the Montoya prompt primitives (F-21). It lives in the engine, next
//! to `net`, so the extension bridge can answer `ai.prompt` without a
//! crate cycle; `webprobe_core::ai` re-exports it for the AI chat tab.

use crate::net::{self, Shared};
use webprobe_support::util;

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

/// POST a chat-completions body and parse the assistant's reply.
pub fn perform(
    shared: &Shared,
    endpoint: &str,
    key: &str,
    body: String,
) -> Result<String, AiError> {
    parse_reply(&perform_raw(shared, endpoint, key, body)?)
}

/// POST a chat-completions body and return the 2xx response body text.
pub fn perform_raw(
    shared: &Shared,
    endpoint: &str,
    key: &str,
    body: String,
) -> Result<String, AiError> {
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
    if chunked && let Some((d, _)) = webprobe_codec::codec::decode_chunked(&b) {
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
    Ok(text)
}
