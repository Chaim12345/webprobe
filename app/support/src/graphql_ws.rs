//! GraphQL over WebSocket (F-27 slice 2, #1318): the message envelopes of
//! the two subprotocols GraphQL subscriptions use, read so a WebSocket
//! message can be shown as the GraphQL operation or result it carries.
//!
//! - `graphql-transport-ws` (the graphql-ws library): `connection_init`,
//!   `connection_ack`, `ping`, `pong`, `subscribe`, `next`, `error`,
//!   `complete`.
//! - The legacy `subscriptions-transport-ws` (subprotocol `graphql-ws`):
//!   `connection_init`, `connection_ack`, `connection_error`, `ka`,
//!   `start`, `data`, `error`, `complete`, `stop`,
//!   `connection_terminate`.
//!
//! Nothing here changes a message: interception and Repeater keep working on
//! the raw frame.

use serde_json::Value;

/// The message types of both subprotocols.
const TYPES: &[&str] = &[
    "connection_init",
    "connection_ack",
    "connection_error",
    "connection_terminate",
    "ping",
    "pong",
    "ka",
    "subscribe",
    "start",
    "next",
    "data",
    "error",
    "complete",
    "stop",
];

/// Longest message decoded; a larger one is shown raw.
const MAX_LEN: usize = 1 << 20;

/// One GraphQL-over-WebSocket message.
#[derive(Clone, Debug, PartialEq)]
pub struct Message {
    /// The envelope's `type`.
    pub kind: String,
    /// The operation id that ties a stream's messages together, if any.
    pub id: Option<String>,
    /// The operation document (`subscribe` / `start`).
    pub query: Option<String>,
    pub operation_name: Option<String>,
    pub variables: Option<Value>,
    /// Any other payload: a result (`next` / `data`), errors, or the
    /// `connection_init` parameters.
    pub payload: Option<Value>,
}

impl Message {
    /// A short description, as a history row or pane title shows it.
    pub fn summary(&self) -> String {
        let what = match self.kind.as_str() {
            "subscribe" | "start" => "operation",
            "next" | "data" => "result",
            "error" | "connection_error" => "error",
            "complete" | "stop" => "stream end",
            "connection_init" | "connection_ack" | "connection_terminate" => "connection",
            _ => "keep-alive",
        };
        match (&self.id, &self.operation_name) {
            (Some(id), Some(name)) => format!("GraphQL {what}: {} {name} (id {id})", self.kind),
            (Some(id), None) => format!("GraphQL {what}: {} (id {id})", self.kind),
            _ => format!("GraphQL {what}: {}", self.kind),
        }
    }
}

/// The GraphQL envelope `text` carries, if it is one: a JSON object whose
/// `type` is one of the two subprotocols' types.
pub fn decode(text: &str) -> Option<Message> {
    if text.len() > MAX_LEN {
        return None;
    }
    let value: Value = serde_json::from_str(text.trim()).ok()?;
    let object = value.as_object()?;
    let kind = object.get("type")?.as_str()?;
    if !TYPES.contains(&kind) {
        return None;
    }
    let id = object.get("id").and_then(|id| match id {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    });
    let payload = object.get("payload").cloned().filter(|p| !p.is_null());
    let operation = matches!(kind, "subscribe" | "start");
    let field = |name: &str| {
        payload
            .as_ref()
            .filter(|_| operation)
            .and_then(|p| p.get(name))
            .cloned()
            .filter(|v| !v.is_null())
    };
    let query = field("query").and_then(|q| q.as_str().map(str::to_string));
    let operation_name = field("operationName").and_then(|q| q.as_str().map(str::to_string));
    let variables = field("variables");
    let payload = if operation { None } else { payload };
    Some(Message {
        kind: kind.to_string(),
        id,
        query,
        operation_name,
        variables,
        payload,
    })
}

/// The message as text for the message pane: a summary line, then the
/// operation document and variables, or the payload, pretty-printed.
pub fn render(message: &Message) -> String {
    let mut out = message.summary();
    out.push('\n');
    if let Some(query) = &message.query {
        out.push_str("\n# Operation\n");
        out.push_str(query.trim());
        out.push('\n');
    }
    if let Some(variables) = &message.variables {
        out.push_str("\n# Variables\n");
        out.push_str(&serde_json::to_string_pretty(variables).unwrap_or_default());
        out.push('\n');
    }
    if let Some(payload) = &message.payload {
        out.push_str("\n# Payload\n");
        out.push_str(&serde_json::to_string_pretty(payload).unwrap_or_default());
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_graphql_transport_ws_subscribe_shows_its_operation_and_variables() {
        let m = decode(
            r#"{"id":"1","type":"subscribe","payload":{"query":"subscription OnMsg($room: ID!) { messageAdded(room: $room) { text } }","operationName":"OnMsg","variables":{"room":"7"}}}"#,
        )
        .unwrap();
        assert_eq!(m.kind, "subscribe");
        assert_eq!(m.id.as_deref(), Some("1"));
        assert_eq!(m.operation_name.as_deref(), Some("OnMsg"));
        assert_eq!(m.variables, Some(serde_json::json!({"room": "7"})));
        assert!(m.payload.is_none());
        let text = render(&m);
        assert!(
            text.starts_with("GraphQL operation: subscribe OnMsg (id 1)\n"),
            "{text}"
        );
        assert!(
            text.contains("# Operation\nsubscription OnMsg($room: ID!)"),
            "{text}"
        );
        assert!(
            text.contains("# Variables\n{\n  \"room\": \"7\"\n}"),
            "{text}"
        );
    }

    #[test]
    fn results_errors_and_stream_ends_of_both_subprotocols_are_read() {
        let next =
            decode(r#"{"id":"1","type":"next","payload":{"data":{"messageAdded":{"text":"hi"}}}}"#)
                .unwrap();
        assert_eq!(next.summary(), "GraphQL result: next (id 1)");
        assert!(render(&next).contains("\"text\": \"hi\""));
        let legacy = decode(r#"{"id":2,"type":"data","payload":{"data":{"n":1}}}"#).unwrap();
        assert_eq!(legacy.summary(), "GraphQL result: data (id 2)");
        let start =
            decode(r#"{"id":"3","type":"start","payload":{"query":"subscription { tick }"}}"#)
                .unwrap();
        assert_eq!(start.query.as_deref(), Some("subscription { tick }"));
        let error =
            decode(r#"{"id":"1","type":"error","payload":[{"message":"denied"}]}"#).unwrap();
        assert_eq!(error.summary(), "GraphQL error: error (id 1)");
        assert_eq!(
            decode(r#"{"id":"1","type":"complete"}"#).unwrap().summary(),
            "GraphQL stream end: complete (id 1)"
        );
        assert_eq!(
            decode(r#"{"type":"ka"}"#).unwrap().summary(),
            "GraphQL keep-alive: ka"
        );
        let init = decode(r#"{"type":"connection_init","payload":{"authToken":"x"}}"#).unwrap();
        assert!(render(&init).contains("# Payload"));
    }

    #[test]
    fn other_messages_are_not_read_as_graphql() {
        for text in [
            "hello",
            "[1,2]",
            r#"{"type":"chat","text":"hi"}"#,
            r#"{"kind":"subscribe"}"#,
            r#"{"type":5}"#,
        ] {
            assert_eq!(decode(text), None, "{text}");
        }
        assert_eq!(
            decode(&format!(
                "{{\"type\":\"ka\",\"x\":\"{}\"}}",
                "a".repeat(MAX_LEN)
            )),
            None
        );
    }
}
