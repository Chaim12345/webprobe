//! The agent's tool-call types (F-22 D1, design 5.2). The loop asks the
//! model for exactly one [`ToolCall`] per turn; this module is the
//! schema and its typed rejections. Everything the model says is
//! untrusted: a rejection here costs one parse retry from the task's
//! budget and never reaches a tool.

use serde::{Deserialize, Serialize};

/// The one-call-per-turn schema version. A call with any other version
/// is rejected; the model is told the version in the system prompt.
pub const CALL_SCHEMA: u32 = 1;

/// The serialized-args cap (design 5.2: 16 KiB).
pub const ARGS_MAX_BYTES: usize = 16 * 1024;

/// The args nesting cap (design 5.2: depth 8).
pub const ARGS_MAX_DEPTH: usize = 8;

/// One tool call as the model returns it. Unknown fields are rejected:
/// a call the schema does not describe is not executed.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolCall {
    /// [`CALL_SCHEMA`].
    pub schema: u32,
    /// The tool: `proxy.history_list`, `proxy.exchange_read`,
    /// `agent.send_one` or `findings.write` in v1.
    pub tool: String,
    /// The tool's arguments, capped by [`ARGS_MAX_BYTES`] and
    /// [`ARGS_MAX_DEPTH`].
    #[serde(default)]
    pub args: serde_json::Value,
    /// The model's id for this call. The one-shot port journals sends
    /// under it (one id, one recorded outcome, forever), so the id must
    /// be unique within the task; a repeated id replays its recorded
    /// outcome and never runs twice.
    pub id: String,
}

/// Why a model reply is not a runnable call. Typed, never a bare string:
/// the loop counts [`CallRejection`]s against the parse-retry budget and
/// feeds the display text back to the model as the retry context.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CallRejection {
    /// The reply is not one JSON object.
    #[error("the reply is not one JSON object: {0}")]
    NotJson(String),
    /// A field the schema does not know, or a malformed one.
    #[error("the call does not match the schema: {0}")]
    BadShape(String),
    /// `schema` is not [`CALL_SCHEMA`].
    #[error("schema version {0} is not supported; the loop speaks {CALL_SCHEMA}")]
    WrongSchema(u32),
    /// The serialized args pass [`ARGS_MAX_BYTES`].
    #[error("the args are {0} bytes; the cap is {ARGS_MAX_BYTES}")]
    ArgsTooLarge(usize),
    /// The args nest deeper than [`ARGS_MAX_DEPTH`].
    #[error("the args nest deeper than {ARGS_MAX_DEPTH}")]
    ArgsTooDeep,
    /// The id is empty.
    #[error("the call id is empty")]
    EmptyId,
}

/// Parse one model reply into its one tool call. The reply must be the
/// JSON object and nothing else: prose around the call is a rejection,
/// so the acceptance fixture's mock model answers with the object only.
pub fn parse_tool_call(reply: &str) -> Result<ToolCall, CallRejection> {
    let value: serde_json::Value =
        serde_json::from_str(reply.trim()).map_err(|e| CallRejection::NotJson(e.to_string()))?;
    if !value.is_object() {
        return Err(CallRejection::NotJson("the reply is not an object".into()));
    }
    let call: ToolCall =
        serde_json::from_value(value).map_err(|e| CallRejection::BadShape(e.to_string()))?;
    if call.schema != CALL_SCHEMA {
        return Err(CallRejection::WrongSchema(call.schema));
    }
    if call.id.is_empty() {
        return Err(CallRejection::EmptyId);
    }
    let size = serde_json::to_vec(&call.args)
        .map_err(|e| CallRejection::BadShape(e.to_string()))?
        .len();
    if size > ARGS_MAX_BYTES {
        return Err(CallRejection::ArgsTooLarge(size));
    }
    if depth(&call.args) > ARGS_MAX_DEPTH {
        return Err(CallRejection::ArgsTooDeep);
    }
    Ok(call)
}

/// The nesting depth of a JSON value: a scalar is 1, each array or
/// object layer adds one.
fn depth(value: &serde_json::Value) -> usize {
    match value {
        serde_json::Value::Array(items) => 1 + items.iter().map(depth).max().unwrap_or(0),
        serde_json::Value::Object(map) => 1 + map.values().map(depth).max().unwrap_or(0),
        _ => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_well_formed_call_parses() {
        let call = parse_tool_call(
            r#"{"schema":1,"tool":"proxy.history_list","args":{"page":0},"id":"t1"}"#,
        )
        .unwrap();
        assert_eq!(call.tool, "proxy.history_list");
        assert_eq!(call.id, "t1");
    }

    #[test]
    fn rejections_are_typed() {
        assert!(matches!(
            parse_tool_call("let me think about this"),
            Err(CallRejection::NotJson(_))
        ));
        assert!(matches!(
            parse_tool_call(r#"[{"schema":1}]"#),
            Err(CallRejection::NotJson(_))
        ));
        assert!(matches!(
            parse_tool_call(r#"{"schema":1,"tool":"x","id":"a","extra":1}"#),
            Err(CallRejection::BadShape(_))
        ));
        assert!(matches!(
            parse_tool_call(r#"{"schema":2,"tool":"x","id":"a"}"#),
            Err(CallRejection::WrongSchema(2))
        ));
        assert!(matches!(
            parse_tool_call(r#"{"schema":1,"tool":"x","id":""}"#),
            Err(CallRejection::EmptyId)
        ));
    }

    #[test]
    fn the_args_caps_hold() {
        let big = "x".repeat(ARGS_MAX_BYTES);
        let reply = format!(r#"{{"schema":1,"tool":"x","id":"a","args":"{big}"}}"#);
        assert!(matches!(
            parse_tool_call(&reply),
            Err(CallRejection::ArgsTooLarge(_))
        ));
        let mut deep = String::from(r#"{"schema":1,"tool":"x","id":"a","args":"#);
        for _ in 0..ARGS_MAX_DEPTH + 1 {
            deep.push_str(r#"{"n":"#);
        }
        deep.push('1');
        for _ in 0..ARGS_MAX_DEPTH + 1 {
            deep.push('}');
        }
        deep.push('}');
        assert!(matches!(
            parse_tool_call(&deep),
            Err(CallRejection::ArgsTooDeep)
        ));
    }
}
