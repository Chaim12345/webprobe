//! `websocket_send`: WebSocket Repeater for an agent task. It opens a
//! connection of its own to an in-scope origin (through the upstream
//! proxy settings, as WebSocket Repeater's "reconnect" does), sends a few
//! messages to the server, collects what the server sends back for a
//! bounded wait, and closes. The scope gate is `agent.send_one`'s. The
//! upgrade request and each message sent count against the task's sends,
//! and the whole exchange must fit the sends left before anything is sent.

use std::io::{Read, Write};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use webprobe_support::io_traits::ProxyIo;

use crate::net::{self, Shared};

use super::send::SendContext;
use super::{ToolResult, redact_for_model};

/// The most messages one call sends.
pub const WS_MAX_MESSAGES: usize = 16;
/// The longest message one call sends.
const WS_MAX_MESSAGE_BYTES: usize = 64 * 1024;
/// The longest wait for the server's messages after the last one sent.
const WS_MAX_WAIT_MS: u64 = 5000;
const WS_DEFAULT_WAIT_MS: u64 = 1000;
/// The most server messages collected, and the most bytes of them.
const WS_MAX_REPLIES: usize = 64;
const WS_MAX_REPLY_BYTES: usize = 256 * 1024;
/// The most bytes of one message the model is shown.
const WS_SHOWN_BYTES: usize = 2048;
/// The longest header name or value the caller may add to the upgrade.
const WS_HEADER_MAX_BYTES: usize = 4096;

/// Args: `https`, `host`, `port`, optional `path` (default `/`), optional
/// `headers` (an object of extra upgrade headers, such as Cookie or
/// Origin), `messages` (text messages for the server, at most
/// [`WS_MAX_MESSAGES`]) and optional `wait_ms` (how long to collect the
/// server's messages after the last one sent; default 1000, at most 5000).
pub fn websocket_send(
    shared: &Shared,
    ctx: &SendContext<'_>,
    args: &serde_json::Value,
    call_id: &str,
    remaining_sends: u32,
) -> ToolResult {
    let reject = |kind: &str, why: String| ToolResult {
        result: format!("rejected:{kind}"),
        context: why,
        history: vec![],
        sends: Some(0),
    };
    let https = args
        .get("https")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let Some(host) = args
        .get("host")
        .and_then(serde_json::Value::as_str)
        .filter(|h| !h.is_empty() && !h.contains(['/', ' ', '\r', '\n']))
    else {
        return reject("bad_args", "websocket_send needs a host".into());
    };
    let Some(port) = args
        .get("port")
        .and_then(serde_json::Value::as_u64)
        .and_then(|p| u16::try_from(p).ok())
        .filter(|p| *p > 0)
    else {
        return reject("bad_args", "websocket_send needs a port 1-65535".into());
    };
    let path = args
        .get("path")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("/");
    if !path.starts_with('/') || path.contains(['\r', '\n', ' ']) {
        return reject(
            "bad_args",
            "websocket_send: path starts with / and holds no spaces or line breaks".into(),
        );
    }
    let messages: Vec<String> = match args.get("messages") {
        None | Some(serde_json::Value::Null) => Vec::new(),
        Some(serde_json::Value::Array(items)) if items.len() <= WS_MAX_MESSAGES => {
            match items
                .iter()
                .map(|v| {
                    v.as_str()
                        .filter(|s| s.len() <= WS_MAX_MESSAGE_BYTES)
                        .map(str::to_string)
                })
                .collect::<Option<Vec<_>>>()
            {
                Some(m) => m,
                None => {
                    return reject(
                        "bad_args",
                        format!(
                            "websocket_send: messages are strings of at most {WS_MAX_MESSAGE_BYTES} bytes"
                        ),
                    );
                }
            }
        }
        Some(_) => {
            return reject(
                "bad_args",
                format!(
                    "websocket_send: messages is an array of at most {WS_MAX_MESSAGES} strings"
                ),
            );
        }
    };
    let wait = match args.get("wait_ms") {
        None | Some(serde_json::Value::Null) => Duration::from_millis(WS_DEFAULT_WAIT_MS),
        Some(v) => match v.as_u64().filter(|ms| *ms <= WS_MAX_WAIT_MS) {
            Some(ms) => Duration::from_millis(ms),
            None => {
                return reject(
                    "bad_args",
                    format!("websocket_send: wait_ms is 0 to {WS_MAX_WAIT_MS}"),
                );
            }
        },
    };
    let mut extra = String::new();
    if let Some(headers) = args.get("headers").filter(|h| !h.is_null()) {
        let Some(map) = headers.as_object() else {
            return reject(
                "bad_args",
                "websocket_send: headers is an object of name: value".into(),
            );
        };
        for (name, value) in map {
            let Some(value) = value.as_str() else {
                return reject(
                    "bad_args",
                    format!("websocket_send: header {name} needs a string value"),
                );
            };
            let reserved = [
                "host",
                "upgrade",
                "connection",
                "sec-websocket-key",
                "sec-websocket-version",
                "sec-websocket-extensions",
                "content-length",
                "transfer-encoding",
            ];
            if name.is_empty()
                || name.len() > WS_HEADER_MAX_BYTES
                || value.len() > WS_HEADER_MAX_BYTES
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
                || value.contains(['\r', '\n'])
                || reserved.contains(&name.to_ascii_lowercase().as_str())
            {
                return reject(
                    "bad_args",
                    format!("websocket_send: header {name} cannot be set"),
                );
            }
            extra.push_str(&format!("{name}: {value}\r\n"));
        }
    }
    // The rails' scope gate, as for agent.send_one.
    let in_scope = ctx.scope.has_includes()
        && ctx.scope.in_scope_exchange(https, host, port, path)
        && ctx.scope.include_names_port(https, host, port, path)
        && (shared.scope.lock()).permits_exchange(https, host, port, path);
    if !in_scope {
        return ToolResult {
            result: "denied:out_of_scope".into(),
            context: format!(
                "{}://{host}:{port} is outside the agent task's scope",
                if https { "wss" } else { "ws" }
            ),
            history: vec![],
            sends: Some(0),
        };
    }
    let needed = 1 + messages.len() as u32;
    if needed > remaining_sends {
        return reject(
            "over_budget",
            format!(
                "websocket_send needs {needed} sends (the upgrade and {} message(s)) and {remaining_sends} remain",
                messages.len()
            ),
        );
    }
    if ctx.cancel.load(Ordering::SeqCst) {
        return ToolResult {
            result: "not_sent".into(),
            context: "websocket_send: the task was cancelled".into(),
            history: vec![],
            sends: Some(0),
        };
    }
    let default_port = if https { 443 } else { 80 };
    let authority = if port == default_port {
        host.to_string()
    } else {
        format!("{host}:{port}")
    };
    let key = webprobe_support::util::b64_encode(&rand::random::<[u8; 16]>());
    let handshake = format!(
        "GET {path} HTTP/1.1\r\nHost: {authority}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n{extra}\r\n"
    );
    let scheme = if https { "wss" } else { "ws" };
    let (mut conn, head) =
        match net::ws_client_connect(shared, host, port, https, handshake.as_bytes()) {
            Ok(v) => v,
            Err(e) => {
                return ToolResult {
                    result: "error:connect".into(),
                    context: format!(
                        "websocket_send {call_id}: {scheme}://{authority}{path} was not opened: {e}"
                    ),
                    history: vec![],
                    sends: Some(1),
                };
            }
        };
    let mut sent = 1u32;
    let mut lines = vec![format!(
        "websocket_send {call_id}: {scheme}://{authority}{path} opened ({})",
        String::from_utf8_lossy(&head)
            .lines()
            .next()
            .unwrap_or("")
            .trim()
    )];
    // Short read slices, so a cancel and the deadline are seen promptly.
    let _ = conn
        .socket()
        .map(|s| s.set_read_timeout(Some(Duration::from_millis(50))));
    let mut buf = Vec::new();
    let mut replies = 0usize;
    let mut reply_bytes = 0usize;
    let mut closed = false;
    for (i, message) in messages.iter().enumerate() {
        if ctx.cancel.load(Ordering::SeqCst) {
            lines.push("(cancelled: the rest was not sent)".into());
            break;
        }
        let frame = net::build_ws_frame(0x81, message.as_bytes(), true);
        if let Err(e) = conn.write_all(&frame).and_then(|()| conn.flush()) {
            lines.push(format!("(the connection failed while sending: {e})"));
            closed = true;
            break;
        }
        sent += 1;
        lines.push(format!(
            "-> {} text {} bytes: {}",
            i + 1,
            message.len(),
            shown(message.as_bytes())
        ));
        // Take what has already come back between messages, without
        // waiting.
        collect(
            &mut conn,
            ctx,
            &mut buf,
            Duration::ZERO,
            (&mut replies, &mut reply_bytes, &mut closed),
            &mut lines,
        );
        if closed {
            break;
        }
    }
    if !closed {
        collect(
            &mut conn,
            ctx,
            &mut buf,
            wait,
            (&mut replies, &mut reply_bytes, &mut closed),
            &mut lines,
        );
    }
    if !closed {
        let _ = conn.write_all(&net::ws_close_frame(1000, "", true));
        let _ = conn.flush();
    }
    lines.push(format!(
        "{replies} message(s) received; {sent} send(s) counted"
    ));
    ToolResult {
        result: "ok".into(),
        context: redact_for_model(&lines.join("\n")),
        history: vec![],
        sends: Some(sent),
    }
}

/// Read the server's frames until `wait` has passed with nothing more to
/// take, a close frame, the caps, or a cancel. A ping is answered.
fn collect(
    conn: &mut net::WsClientConn,
    ctx: &SendContext<'_>,
    buf: &mut Vec<u8>,
    wait: Duration,
    (replies, reply_bytes, closed): (&mut usize, &mut usize, &mut bool),
    lines: &mut Vec<String>,
) {
    let until = Instant::now() + wait;
    // A fragmented message in progress: its opcode and payload so far.
    let mut partial: Option<(u8, Vec<u8>)> = None;
    let mut chunk = [0u8; 8192];
    // One read is always tried, so a zero wait still takes what has come.
    let mut read_once = false;
    loop {
        while let Some((opcode, _masked, payload, used)) = net::parse_ws_frame(buf) {
            let fin = buf.first().is_some_and(|b| b & 0x80 != 0);
            buf.drain(..used);
            match opcode {
                0x8 => {
                    let code = payload
                        .get(..2)
                        .map(|c| u16::from_be_bytes([c[0], c[1]]))
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "no code".into());
                    lines.push(format!("<- close ({code})"));
                    let _ = conn.write_all(&net::ws_close_frame(1000, "", true));
                    *closed = true;
                    return;
                }
                0x9 => {
                    let _ = conn.write_all(&net::build_ws_frame(0x8a, &payload, true));
                    lines.push("<- ping (answered)".into());
                }
                0xa => lines.push("<- pong".into()),
                _ => {
                    let (op, data) = match (opcode, partial.take()) {
                        (0x0, Some((op, mut data))) => {
                            data.extend_from_slice(&payload);
                            (op, data)
                        }
                        (op, _) => (op, payload),
                    };
                    if !fin {
                        partial = Some((op, data));
                        continue;
                    }
                    *replies += 1;
                    *reply_bytes += data.len();
                    lines.push(format!(
                        "<- {} {} {} bytes: {}",
                        replies,
                        if op == 0x2 { "binary" } else { "text" },
                        data.len(),
                        shown(&data)
                    ));
                    if *replies >= WS_MAX_REPLIES || *reply_bytes >= WS_MAX_REPLY_BYTES {
                        lines.push("(the reply cap was reached)".into());
                        return;
                    }
                }
            }
        }
        if ctx.cancel.load(Ordering::SeqCst) || (read_once && Instant::now() >= until) {
            return;
        }
        read_once = true;
        match conn.read(&mut chunk) {
            Ok(0) => {
                lines.push("(the server closed the connection)".into());
                *closed = true;
                return;
            }
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(e) => {
                lines.push(format!("(the connection failed: {e})"));
                *closed = true;
                return;
            }
        }
    }
}

/// A message as the model is shown it: text up to [`WS_SHOWN_BYTES`], or
/// base64 for bytes that are not UTF-8.
fn shown(data: &[u8]) -> String {
    let cut = &data[..data.len().min(WS_SHOWN_BYTES)];
    let more = if data.len() > cut.len() { " ..." } else { "" };
    match std::str::from_utf8(cut) {
        Ok(text) => format!("{text:?}{more}"),
        Err(_) => format!("base64:{}{more}", webprobe_support::util::b64_encode(cut)),
    }
}
