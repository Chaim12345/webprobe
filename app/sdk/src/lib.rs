//! Blocking client for the WebProbe REST API.
//!
//! The API key is a path prefix, as in Burp. The client speaks `http://`
//! only; the default listener is loopback, and a TLS listener is not
//! implemented yet.
//!
//! ```no_run
//! let client = webprobe_sdk::Client::new("http://127.0.0.1:8080", "KEY");
//! let tools = client.tools().unwrap();
//! let status = client.call("project_info", serde_json::json!({})).unwrap();
//! ```

use std::io::{Read, Write};
use std::net::TcpStream;

use serde_json::{Value, json};

#[derive(Debug)]
pub struct Error(pub String);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

/// A WebProbe REST API client.
pub struct Client {
    base: String,
    key: String,
}

impl Client {
    /// `base` is `http://host:port`; `key` is the API key path prefix.
    pub fn new(base: impl Into<String>, key: impl Into<String>) -> Self {
        Self {
            base: base.into(),
            key: key.into(),
        }
    }

    /// `GET /v0.1/tools`.
    pub fn tools(&self) -> Result<Value, Error> {
        self.send("GET", "/v0.1/tools", None)
    }

    /// `POST /v0.1/tools/call` with no scope origins.
    pub fn call(&self, tool: &str, args: Value) -> Result<Value, Error> {
        self.send(
            "POST",
            "/v0.1/tools/call",
            Some(&json!({"tool": tool, "args": args})),
        )
    }

    /// `POST /v0.1/tools/call` with the origins that build the task scope.
    pub fn call_in_scope(
        &self,
        tool: &str,
        args: Value,
        origins: &[String],
    ) -> Result<Value, Error> {
        self.send(
            "POST",
            "/v0.1/tools/call",
            Some(&json!({"tool": tool, "args": args, "origins": origins})),
        )
    }

    /// `POST /v0.1/scan`.
    pub fn scan(&self, urls: &[String]) -> Result<Value, Error> {
        self.send("POST", "/v0.1/scan", Some(&json!({"urls": urls})))
    }

    /// `GET /v0.1/scan/{id}`.
    pub fn scan_status(&self, id: &str) -> Result<Value, Error> {
        self.send("GET", &format!("/v0.1/scan/{id}"), None)
    }

    /// `GET /v0.1/openapi.json`.
    pub fn openapi(&self) -> Result<Value, Error> {
        self.send("GET", "/v0.1/openapi.json", None)
    }

    fn send(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value, Error> {
        let rest = self
            .base
            .strip_prefix("http://")
            .ok_or_else(|| Error("only http:// is supported".into()))?;
        let host_port = rest.split('/').next().unwrap_or(rest);
        let (host, port) = match host_port.rsplit_once(':') {
            Some((host, port)) => (
                host,
                port.parse::<u16>()
                    .map_err(|_| Error("invalid port".into()))?,
            ),
            None => (host_port, 80),
        };
        let mut stream = TcpStream::connect((host, port)).map_err(|e| Error(e.to_string()))?;
        let body = body.map(Value::to_string).unwrap_or_default();
        let request = format!(
            "{method} /{}{path} HTTP/1.1\r\nhost: {host}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            self.key,
            body.len()
        );
        stream
            .write_all(request.as_bytes())
            .map_err(|e| Error(e.to_string()))?;
        let mut response = Vec::new();
        stream
            .read_to_end(&mut response)
            .map_err(|e| Error(e.to_string()))?;
        let text = String::from_utf8_lossy(&response);
        let (head, body) = text
            .split_once("\r\n\r\n")
            .ok_or_else(|| Error("malformed HTTP response".into()))?;
        let status: u16 = head
            .split_whitespace()
            .nth(1)
            .ok_or_else(|| Error("malformed status line".into()))?
            .parse()
            .map_err(|_| Error("malformed status code".into()))?;
        if status >= 400 {
            return Err(Error(format!("HTTP {status}: {body}")));
        }
        serde_json::from_str(body).map_err(|e| Error(e.to_string()))
    }
}
