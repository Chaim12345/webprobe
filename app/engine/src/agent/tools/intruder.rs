//! `intruder.attack` (#1388): an Intruder Sniper attack for an agent
//! task. The request template marks positions with `§`; each payload is
//! placed in one position at a time (the others keep their base value),
//! and every request goes through the same one-shot port as
//! `agent.send_one`, under the same scope gate, response cap, cancel and
//! journal. The whole attack must fit the task's remaining sends: an
//! attack that would overrun is refused before anything is sent, so the
//! model can retry with fewer payloads.

use std::sync::atomic::Ordering;

use webprobe_support::util;

use crate::net::Shared;
use crate::net::parse_markers;

use super::send::{SendContext, send_request};
use super::{ToolResult, counted_send_result};

/// The payload cap per attack (the sends budget bounds it as well).
pub const INTRUDER_MAX_PAYLOADS: usize = 64;

/// The shown cut of a payload in the results table.
const PAYLOAD_SHOWN: usize = 60;

/// Args: `https`, `host`, `port`, the template as either `request_b64`
/// (standard base64) or `request` (UTF-8 text; every LF becomes CRLF),
/// with positions between `§` marks, `payloads` (array of strings), and
/// optional `grep` (a string; matching responses are flagged).
/// `remaining_sends` is the task's unspent send budget.
pub fn attack(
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
    let (https, host, port, template) = match super::send::parse_args(args) {
        Ok(v) => v,
        Err(e) => {
            return reject(
                "bad_args",
                e.to_string().replace("send_one", "intruder.attack"),
            );
        }
    };
    let Ok(template) = String::from_utf8(template) else {
        return reject(
            "bad_args",
            "the intruder.attack template must be UTF-8 text".into(),
        );
    };
    let payloads: Vec<String> = args
        .get("payloads")
        .and_then(serde_json::Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    if payloads.is_empty() {
        return reject(
            "bad_args",
            "intruder.attack needs a payloads array of strings".into(),
        );
    }
    if payloads.len() > INTRUDER_MAX_PAYLOADS {
        return reject(
            "bad_args",
            format!("intruder.attack takes at most {INTRUDER_MAX_PAYLOADS} payloads"),
        );
    }
    let segs = parse_markers(&template);
    let positions = segs.iter().filter(|s| s.is_marker).count();
    if positions == 0 {
        return reject(
            "bad_args",
            "the template marks no position: put the value to replace between § marks".into(),
        );
    }
    let needed = positions * payloads.len();
    if needed > remaining_sends as usize {
        return reject(
            "over_budget",
            format!(
                "the attack needs {needed} requests ({positions} position(s) x {} payload(s)) and {remaining_sends} sends remain; send fewer payloads",
                payloads.len()
            ),
        );
    }
    let grep = args
        .get("grep")
        .and_then(serde_json::Value::as_str)
        .filter(|g| !g.is_empty())
        .map(str::to_string);
    let mut rows = String::new();
    let mut history = Vec::new();
    let mut sent = 0u32;
    let mut k = 0usize;
    'positions: for pos in 0..positions {
        for payload in &payloads {
            if ctx.cancel.load(Ordering::SeqCst) {
                rows.push_str("(cancelled: the rest of the attack was not sent)\n");
                break 'positions;
            }
            k += 1;
            let request = build(&segs, pos, payload);
            let request = util::update_content_length(request.as_bytes());
            let out = send_request(
                shared,
                ctx,
                https,
                host.clone(),
                port,
                request,
                &format!("{call_id}.{k}"),
            );
            if counted_send_result(&out.result) {
                sent += 1;
            }
            let entry = out.history.first().and_then(|id| shared.history.get(*id));
            let (status, len, hit) = match &entry {
                Some(e) => {
                    let body = e.resp_raw.as_deref().unwrap_or_default();
                    let hit = grep
                        .as_ref()
                        .is_some_and(|g| util::find_sub(body, g.as_bytes()).is_some());
                    (e.status.to_string(), e.resp_len, hit)
                }
                None => ("-".to_string(), 0, false),
            };
            let shown: String = payload.chars().take(PAYLOAD_SHOWN).collect();
            rows.push_str(&format!(
                "{k} pos {} payload {:?} -> {} status {status}, {len} bytes{}{}\n",
                pos + 1,
                shown,
                out.result,
                if hit { ", grep match" } else { "" },
                entry
                    .as_ref()
                    .map(|e| format!(", exchange #{}", e.id))
                    .unwrap_or_default(),
            ));
            history.extend(out.history);
        }
    }
    ToolResult {
        result: if sent > 0 {
            "ok".into()
        } else {
            "not_sent".into()
        },
        context: format!(
            "intruder.attack {call_id}: {sent} of {needed} request(s) sent to {}://{host}:{port}\n{rows}",
            if https { "https" } else { "http" }
        ),
        history,
        sends: Some(sent),
    }
}

/// The template with position `pos` set to `payload` and the other
/// positions at their base values, marks removed.
fn build(segs: &[crate::net::MarkerSeg], pos: usize, payload: &str) -> String {
    let mut out = String::new();
    let mut marker = 0;
    for s in segs {
        if s.is_marker {
            out.push_str(if marker == pos { payload } else { &s.text });
            marker += 1;
        } else {
            out.push_str(&s.text);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniper_places_each_payload_in_one_position() {
        let segs = parse_markers("GET /?a=§1§&b=§2§ HTTP/1.1\r\n\r\n");
        assert_eq!(build(&segs, 0, "X"), "GET /?a=X&b=2 HTTP/1.1\r\n\r\n");
        assert_eq!(build(&segs, 1, "X"), "GET /?a=1&b=X HTTP/1.1\r\n\r\n");
    }
}
