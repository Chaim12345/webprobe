//! The agent's v1 tools (F-22 D1, design 5.3). Each tool takes the
//! parsed call's args, runs against the engine's shared state under the
//! task's rails, and returns a [`ToolResult`]: the redacted context the
//! model sees plus the history ids the journal references.

pub mod findings;
pub mod history;
pub mod intruder;
pub mod scanner;
pub mod send;
pub mod websocket;

/// What a tool run produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolResult {
    /// `ok` for a run that produced its context; typed failures use the
    /// denial/rejection vocabulary of the journal's OutcomeRecord.
    pub result: String,
    /// The redacted text appended to the model context.
    pub context: String,
    /// History exchange ids this run touched.
    pub history: Vec<u64>,
    /// For a tool that sends several requests (`intruder.attack`): how
    /// many reached the wire and count against the sends budget. None
    /// for the others (`agent.send_one` counts by its result).
    pub sends: Option<u32>,
}

impl ToolResult {
    pub fn ok(context: String, history: Vec<u64>) -> Self {
        Self {
            result: "ok".into(),
            context,
            history,
            sends: None,
        }
    }
}

/// Whether a journaled `agent.send_one` outcome counts against the
/// sends budget (and the card's sends counter reads the journal the
/// same way): denials and bad-args rejections never reached the wire
/// (reviewer, #1373 r1).
pub fn counted_send_result(result: &str) -> bool {
    !result.starts_with("denied:") && !result.starts_with("rejected:")
}

/// Redact before provider disclosure (design 5.6): Authorization,
/// Cookie and Set-Cookie header values and bearer tokens are masked in
/// anything that leaves for the model.
pub fn redact_for_model(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let trimmed = line.trim_start();
        let masked = [
            "authorization:",
            "proxy-authorization:",
            "cookie:",
            "set-cookie:",
        ]
        .iter()
        .any(|h| {
            trimmed.len() > h.len()
                && trimmed
                    .get(..h.len())
                    .is_some_and(|start| start.eq_ignore_ascii_case(h))
        });
        if masked {
            let name_end = line.find(':').unwrap_or(0);
            out.push_str(&line[..=name_end]);
            out.push_str(" [redacted]");
            if line.ends_with('\n') {
                out.push('\n');
            }
        } else {
            out.push_str(line);
        }
    }
    redact_bearers(&out)
}

/// `Bearer <token>` in any remaining text (an Authorization value the
/// header pass missed, a token in a body).
fn redact_bearers(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = find_bearer(rest) {
        let after = &rest[i + "bearer ".len()..];
        let token_len = after
            .find(|c: char| !(c.is_ascii_alphanumeric() || "._~-+/=".contains(c)))
            .unwrap_or(after.len());
        out.push_str(&rest[..i]);
        out.push_str("Bearer [redacted]");
        rest = &after[token_len..];
    }
    out.push_str(rest);
    out
}

/// Case-insensitive `Bearer ` followed by a token character.
fn find_bearer(text: &str) -> Option<usize> {
    let lower = text.to_ascii_lowercase();
    let mut start = 0;
    while let Some(i) = lower[start..].find("bearer ") {
        let at = start + i;
        let next = text.as_bytes().get(at + "bearer ".len()).copied();
        if next.is_some_and(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b)) {
            return Some(at);
        }
        start = at + 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_and_bearers_are_masked() {
        let text = "GET / HTTP/1.1\r\nAuthorization: Bearer abc.def.ghi\r\nProxy-Authorization: Basic dXNlcjpwYXNz\r\nCookie: sid=SECRET\r\nSet-Cookie: x=y\r\nHost: h\r\n\r\ntoken is Bearer zzz-9 and q=SECRET stays";
        let out = redact_for_model(text);
        assert!(out.contains("Authorization: [redacted]"), "{out}");
        assert!(out.contains("Proxy-Authorization: [redacted]"), "{out}");
        assert!(!out.contains("dXNlcjpwYXNz"), "{out}");
        assert!(out.contains("Cookie: [redacted]"), "{out}");
        assert!(out.contains("Set-Cookie: [redacted]"), "{out}");
        assert!(out.contains("Host: h"), "{out}");
        assert!(
            out.contains("Bearer [redacted] and q=SECRET stays"),
            "{out}"
        );
        assert!(!out.contains("abc.def.ghi"));
        assert!(!out.contains("SECRET\r"), "{out}");
        assert!(!out.contains("zzz-9"));
    }
}
