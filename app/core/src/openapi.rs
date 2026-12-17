//! OpenAPI 3.1 description of the WebProbe REST API, generated from the
//! same tool catalog the native agent, MCP server and CLI use. This is the
//! machine-readable contract an SDK or another agent can code against.

use serde_json::{Value, json};

use crate::agent::artex::catalog;

fn key_param() -> Value {
    json!({"name": "key", "in": "path", "required": true, "schema": {"type": "string"}})
}

/// The OpenAPI document. `server` is the base URL clients use (`/` when the
/// API serves the document itself).
pub fn document(server: &str) -> Value {
    let tools: Vec<String> = catalog::specs().into_iter().map(|spec| spec.name).collect();
    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "WebProbe API",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "Agent-native control plane. The API key is a path prefix. Every tool the desktop UI uses is reachable here, over MCP and from the CLI."
        },
        "servers": [{"url": server}],
        "paths": {
            "/{key}/v0.1/tools": {
                "get": {
                    "summary": "List the tool catalog",
                    "parameters": [key_param()],
                    "responses": {"200": {"description": "Tools with JSON Schema parameters"}}
                }
            },
            "/{key}/v0.1/tools/call": {
                "post": {
                    "summary": "Invoke one tool",
                    "parameters": [key_param()],
                    "requestBody": {
                        "required": true,
                        "content": {"application/json": {"schema": {
                            "type": "object",
                            "required": ["tool"],
                            "properties": {
                                "tool": {"type": "string", "enum": tools},
                                "args": {"type": "object"},
                                "origins": {"type": "array", "items": {"type": "string"}},
                                "project": {"type": "string"},
                                "goal": {"type": "string"},
                                "task": {"type": "integer"}
                            }
                        }}}
                    },
                    "responses": {"200": {"description": "Tool result"}}
                }
            },
            "/{key}/v0.1/scan": {
                "post": {
                    "summary": "Start an active scan",
                    "parameters": [key_param()],
                    "requestBody": {
                        "required": true,
                        "content": {"application/json": {"schema": {
                            "type": "object",
                            "required": ["urls"],
                            "properties": {"urls": {"type": "array", "items": {"type": "string"}}}
                        }}}
                    },
                    "responses": {"201": {"description": "Task id"}}
                }
            },
            "/{key}/v0.1/scan/{task_id}": {
                "get": {
                    "summary": "Scan status",
                    "parameters": [
                        key_param(),
                        {"name": "task_id", "in": "path", "required": true, "schema": {"type": "string"}}
                    ],
                    "responses": {"200": {"description": "Status"}}
                }
            },
            "/{key}/v0.1/knowledge_base/issue_definitions": {
                "get": {
                    "summary": "Issue definitions",
                    "parameters": [key_param()],
                    "responses": {"200": {"description": "Definitions"}}
                }
            },
            "/{key}/v0.1/dashboard/data": {
                "get": {
                    "summary": "Dashboard snapshot",
                    "parameters": [key_param()],
                    "responses": {"200": {"description": "Snapshot"}}
                }
            },
            "/{key}/v0.1/openapi.json": {
                "get": {
                    "summary": "This document",
                    "parameters": [key_param()],
                    "responses": {"200": {"description": "OpenAPI document"}}
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn document_describes_tools_and_scan() {
        let doc = document("/");
        assert_eq!(doc["openapi"], "3.1.0");
        let tools = doc["paths"]["/{key}/v0.1/tools/call"]["post"]["requestBody"]["content"]
            ["application/json"]["schema"]["properties"]["tool"]["enum"]
            .as_array()
            .expect("tool enum");
        assert!(tools.iter().any(|name| name == "project_info"));
        assert!(doc["paths"]["/{key}/v0.1/scan"]["post"].is_object());
        assert!(doc["paths"]["/{key}/v0.1/openapi.json"]["get"].is_object());
    }
}
