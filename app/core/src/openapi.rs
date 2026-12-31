//! OpenAPI 3.1 description of the WebProbe REST API, generated from the
//! same tool catalog the native agent, MCP server and CLI use. This is the
//! machine-readable contract an SDK or another agent can code against.

use serde_json::{Value, json};

use crate::agent::artex::catalog;

fn scope_rule() -> Value {
    json!({
        "type": "object",
        "required": ["rule"],
        "properties": {"rule": {"type": "string"}}
    })
}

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
                    "summary": "Start a scan: crawl from the URLs and audit what is found. A field that is not listed is refused.",
                    "parameters": [key_param()],
                    "requestBody": {
                        "required": true,
                        "content": {"application/json": {"schema": {
                            "type": "object",
                            "required": ["urls"],
                            "additionalProperties": false,
                            "properties": {
                                "urls": {"type": "array", "items": {"type": "string"}},
                                "name": {"type": "string"},
                                "scope": {
                                    "type": "object",
                                    "description": "URL prefixes. A prefix without a protocol is for http and https.",
                                    "properties": {
                                        "type": {"const": "SimpleScope"},
                                        "include": {"type": "array", "items": scope_rule()},
                                        "exclude": {"type": "array", "items": scope_rule()}
                                    }
                                },
                                "scan_configurations": {
                                    "type": "array",
                                    "items": {"oneOf": [
                                        {
                                            "type": "object",
                                            "required": ["type", "name"],
                                            "properties": {
                                                "type": {"const": "NamedConfiguration"},
                                                "name": {"type": "string"}
                                            }
                                        },
                                        {
                                            "type": "object",
                                            "required": ["type", "config"],
                                            "properties": {
                                                "type": {"const": "CustomConfiguration"},
                                                "config": {"type": "string", "description": "An exported configuration, as text"}
                                            }
                                        }
                                    ]}
                                },
                                "application_logins": {
                                    "type": "array",
                                    "maxItems": 1,
                                    "items": {
                                        "type": "object",
                                        "required": ["username", "password"],
                                        "properties": {
                                            "type": {"const": "UsernameAndPasswordLogin"},
                                            "username": {"type": "string"},
                                            "password": {"type": "string"},
                                            "label": {"type": "string"}
                                        }
                                    }
                                },
                                "resource_pool": {"type": "string"},
                                "protocol_option": {"type": "string", "enum": ["httpAndHttps", "specified"]}
                            }
                        }}}
                    },
                    "responses": {
                        "201": {"description": "Task id"},
                        "400": {"description": "Why the scan was not started"}
                    }
                }
            },
            "/{key}/v0.1/scan/{task_id}": {
                "get": {
                    "summary": "The status, progress and issues of a scan",
                    "parameters": [
                        key_param(),
                        {"name": "task_id", "in": "path", "required": true, "schema": {"type": "string"}},
                        {"name": "after", "in": "query", "description": "Only issue events after the one with this id", "schema": {"type": "integer"}},
                        {"name": "issue_events", "in": "query", "description": "At most this many issue events", "schema": {"type": "integer"}}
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
