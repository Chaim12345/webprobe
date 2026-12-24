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
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use serde_json::{Value, json};

#[derive(Debug)]
pub struct Error(pub String);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

/// How long a connect may take.
const CONNECT_TIME: Duration = Duration::from_secs(10);
/// How long the server may stay silent, unless [`Client::with_timeout`] says
/// otherwise. A tool call answers when the tool is done.
const ANSWER_TIME: Duration = Duration::from_secs(300);

/// A WebProbe REST API client.
pub struct Client {
    base: String,
    key: String,
    timeout: Duration,
}

impl Client {
    /// `base` is `http://host:port`; `key` is the API key path prefix.
    pub fn new(base: impl Into<String>, key: impl Into<String>) -> Self {
        Self {
            base: base.into(),
            key: key.into(),
            timeout: ANSWER_TIME,
        }
    }

    /// How long a call waits for a server that says nothing (5 minutes unless
    /// set). At least one millisecond.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout.max(Duration::from_millis(1));
        self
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
        let (host, port) = split_authority(host_port)?;
        let mut stream = connect(host, port)?;
        stream
            .set_read_timeout(Some(self.timeout))
            .and_then(|()| stream.set_write_timeout(Some(self.timeout)))
            .map_err(|e| Error(e.to_string()))?;
        let body = body.map(Value::to_string).unwrap_or_default();
        let request = format!(
            "{method} /{}{path} HTTP/1.1\r\nhost: {host_port}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            self.key,
            body.len()
        );
        stream
            .write_all(request.as_bytes())
            .map_err(|e| Error(e.to_string()))?;
        let mut response = Vec::new();
        stream
            .read_to_end(&mut response)
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => {
                    Error(format!("no answer within {} s", self.timeout.as_secs_f32()))
                }
                _ => Error(e.to_string()),
            })?;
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

/// The host, without the brackets of an IPv6 address, and the port.
fn split_authority(authority: &str) -> Result<(&str, u16), Error> {
    let (host, port) = match authority.strip_prefix('[') {
        Some(rest) => rest
            .split_once(']')
            .ok_or_else(|| Error("invalid IPv6 address".into()))?,
        None => match authority.find(':') {
            Some(at) => authority.split_at(at),
            None => (authority, ""),
        },
    };
    let port = match port.strip_prefix(':') {
        Some(port) => port.parse().map_err(|_| Error("invalid port".into()))?,
        None if port.is_empty() => 80,
        None => return Err(Error("invalid port".into())),
    };
    Ok((host, port))
}

/// Connect to the first address of `host` that answers.
fn connect(host: &str, port: u16) -> Result<TcpStream, Error> {
    let addresses = (host, port)
        .to_socket_addrs()
        .map_err(|e| Error(e.to_string()))?;
    let mut failed = Error(format!("{host} has no address"));
    for address in addresses {
        match TcpStream::connect_timeout(&address, CONNECT_TIME) {
            Ok(stream) => return Ok(stream),
            Err(e) => failed = Error(e.to_string()),
        }
    }
    Err(failed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_authority_is_split_into_host_and_port() {
        for (authority, host, port) in [
            ("127.0.0.1:8080", "127.0.0.1", 8080),
            ("localhost", "localhost", 80),
            ("[::1]:8080", "::1", 8080),
            ("[::1]", "::1", 80),
        ] {
            assert_eq!(split_authority(authority).unwrap(), (host, port));
        }
        for bad in ["::1", "[::1", "[::1]8080", "host:port"] {
            assert!(split_authority(bad).is_err(), "{bad}");
        }
    }

    /// A server that accepts and stays silent does not hold the caller.
    #[test]
    fn a_silent_server_is_an_error() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let client = Client::new(base, "k").with_timeout(Duration::from_millis(50));
        let failed = client.tools().unwrap_err();
        assert!(failed.0.starts_with("no answer within"), "{failed}");
    }
}
