//! Native tool calling for the ARTEX-style agent: the model receives
//! OpenAI `tools` schemas and answers with `tool_calls`; nothing is
//! parsed out of a JSON-in-prompt reply.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::net::Shared;

/// One tool the model may call, as an OpenAI function schema.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ToolSpec {
    pub name: String,
    pub description: String,
    pub parameters: serde_json::Value,
    /// What a call does, for a client that asks before some of them; `None`
    /// for a tool that does not say, which the catalog's test refuses.
    #[serde(default)]
    pub hints: Option<ToolHints>,
}

/// What calling a tool does: MCP's tool annotations, declared beside each
/// tool's definition (#1685).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolHints {
    /// Stores nothing, changes nothing and sends nothing.
    pub read_only: bool,
    /// Removes, replaces or stops something the user has.
    pub destructive: bool,
    /// Reaches beyond this machine, or lets something else do so.
    pub open_world: bool,
}

impl ToolSpec {
    pub fn new(name: &str, description: &str, parameters: serde_json::Value) -> Self {
        Self {
            name: name.to_string(),
            description: description.to_string(),
            parameters,
            hints: None,
        }
    }

    fn hinted(mut self, set: impl FnOnce(&mut ToolHints)) -> Self {
        set(self.hints.get_or_insert_default());
        self
    }

    /// The tool only reads or computes.
    pub fn reads(self) -> Self {
        self.hinted(|h| h.read_only = true)
    }

    /// The tool adds to the session or changes a setting; nothing is lost.
    pub fn changes(self) -> Self {
        self.hinted(|h| h.read_only = false)
    }

    /// The tool removes, replaces or stops something.
    pub fn destroys(self) -> Self {
        self.hinted(|h| h.destructive = true)
    }

    /// The tool sends to a target or another outside service.
    pub fn sends(self) -> Self {
        self.hinted(|h| h.open_world = true)
    }

    fn to_openai(&self) -> serde_json::Value {
        serde_json::json!({
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.parameters,
            }
        })
    }
}

/// One native tool call the model asked for.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    pub args: serde_json::Value,
}

/// One model reply: prose and/or native tool calls, plus real token usage.
#[derive(Clone, Debug, PartialEq)]
pub struct Reply {
    pub text: Option<String>,
    pub calls: Vec<ToolCall>,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    System,
    User,
    Assistant,
    Tool,
}

impl Role {
    fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::User => "user",
            Self::Assistant => "assistant",
            Self::Tool => "tool",
        }
    }
}

/// One conversation message, including the native tool-call shape.
#[derive(Clone, Debug, PartialEq)]
pub struct Message {
    pub role: Role,
    pub content: String,
    pub tool_calls: Vec<ToolCall>,
    pub tool_call_id: Option<String>,
}

impl Message {
    pub fn user(content: impl Into<String>) -> Self {
        Self {
            role: Role::User,
            content: content.into(),
            tool_calls: Vec::new(),
            tool_call_id: None,
        }
    }

    pub fn assistant_text(content: impl Into<String>) -> Self {
        Self {
            role: Role::Assistant,
            content: content.into(),
            tool_calls: Vec::new(),
            tool_call_id: None,
        }
    }

    pub fn assistant_calls(calls: Vec<ToolCall>) -> Self {
        Self {
            role: Role::Assistant,
            content: String::new(),
            tool_calls: calls,
            tool_call_id: None,
        }
    }

    pub fn tool(call_id: &str, content: impl Into<String>) -> Self {
        Self {
            role: Role::Tool,
            content: content.into(),
            tool_calls: Vec::new(),
            tool_call_id: Some(call_id.to_string()),
        }
    }

    fn to_openai(&self) -> serde_json::Value {
        let content = if self.content.is_empty() && !self.tool_calls.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::Value::String(self.content.clone())
        };
        let mut value = serde_json::json!({ "role": self.role.as_str(), "content": content });
        if !self.tool_calls.is_empty() {
            value["tool_calls"] = self
                .tool_calls
                .iter()
                .map(|call| {
                    serde_json::json!({
                        "id": call.id,
                        "type": "function",
                        "function": {
                            "name": call.name,
                            "arguments": call.args.to_string(),
                        }
                    })
                })
                .collect();
        }
        if let Some(id) = &self.tool_call_id {
            value["tool_call_id"] = serde_json::json!(id);
        }
        value
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ModelError {
    #[error("transport: {0}")]
    Transport(String),
    #[error("protocol: {0}")]
    Protocol(String),
}

/// The model boundary. Implementations own the wire protocol; the session
/// owns budgets, retries and the journal.
pub trait Model: Send + Sync {
    fn complete(
        &self,
        system: &str,
        messages: &[Message],
        tools: &[ToolSpec],
    ) -> Result<Reply, ModelError>;
}

/// OpenAI-compatible chat-completions client using WebProbe's own transport.
pub struct HttpModel {
    pub shared: Arc<Shared>,
    pub endpoint: String,
    pub model: String,
    pub key: String,
    pub temperature: Option<f64>,
}

impl Model for HttpModel {
    fn complete(
        &self,
        system: &str,
        messages: &[Message],
        tools: &[ToolSpec],
    ) -> Result<Reply, ModelError> {
        let body = request_body(&self.model, system, messages, tools, self.temperature);
        let raw = crate::ai::perform_raw(&self.shared, &self.endpoint, &self.key, body)
            .map_err(|e| ModelError::Transport(e.to_string()))?;
        parse_reply(&raw)
    }
}

/// Build the chat-completions request body. `tools` empty omits the field
/// so a plain chat still works against strict gateways.
pub fn request_body(
    model: &str,
    system: &str,
    messages: &[Message],
    tools: &[ToolSpec],
    temperature: Option<f64>,
) -> String {
    let mut body = serde_json::json!({
        "model": model,
        "messages": std::iter::once(serde_json::json!({
            "role": "system",
            "content": system,
        }))
        .chain(messages.iter().map(Message::to_openai))
        .collect::<Vec<_>>(),
    });
    if !tools.is_empty() {
        body["tools"] = tools.iter().map(ToolSpec::to_openai).collect();
        body["tool_choice"] = serde_json::json!("auto");
    }
    if let Some(t) = temperature {
        body["temperature"] = serde_json::json!(t);
    }
    body.to_string()
}

/// An id for a tool call the gateway gave none. Never the same twice: the
/// one-shot port refuses a second send under an id it has seen (#1842).
fn own_call_id() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    format!("call_wp_{}", NEXT.fetch_add(1, Ordering::Relaxed))
}

/// Parse an OpenAI-compatible reply, including native `tool_calls`.
pub fn parse_reply(body: &str) -> Result<Reply, ModelError> {
    let value: serde_json::Value = serde_json::from_str(body)
        .map_err(|e| ModelError::Protocol(format!("invalid JSON: {e}")))?;
    let message = value
        .pointer("/choices/0/message")
        .ok_or_else(|| ModelError::Protocol("reply has no choices[0].message".into()))?;
    let text = message
        .get("content")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let mut calls = Vec::new();
    if let Some(list) = message
        .get("tool_calls")
        .and_then(serde_json::Value::as_array)
    {
        for call in list {
            let name = call
                .pointer("/function/name")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| ModelError::Protocol("tool_call has no function.name".into()))?;
            let raw_args = call
                .pointer("/function/arguments")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("{}");
            let args = serde_json::from_str(raw_args)
                .unwrap_or_else(|_| serde_json::json!({ "unparsed": raw_args }));
            let id = call
                .get("id")
                .and_then(serde_json::Value::as_str)
                .filter(|id| !id.is_empty())
                .map(str::to_string)
                .unwrap_or_else(own_call_id);
            calls.push(ToolCall {
                id,
                name: name.to_string(),
                args,
            });
        }
    }
    Ok(Reply {
        text,
        calls,
        prompt_tokens: value
            .pointer("/usage/prompt_tokens")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
        completion_tokens: value
            .pointer("/usage/completion_tokens")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
    })
}
