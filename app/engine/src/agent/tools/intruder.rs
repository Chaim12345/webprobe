//! `intruder.attack` (#1388): an Intruder attack for an agent task. The
//! request template marks positions with `§`. The default is Sniper: each
//! payload is placed in one position at a time (the others keep their
//! base value). `attack_type` chooses battering ram, pitchfork or cluster
//! bomb, with `payload_sets` giving one set per position for the last
//! two. Every request goes through the same one-shot port as
//! `agent.send_one`, under the same scope gate, response cap, cancel and
//! journal. The whole attack must fit the task's remaining sends: an
//! attack that would overrun is refused before anything is sent, so the
//! model can retry with fewer payloads.

use std::sync::atomic::Ordering;

use webprobe_support::util;

use webprobe_intruder::intruder::{self, AttackType, Template};

use crate::net::Shared;

use super::send::{SendContext, send_request};
use super::{ToolResult, counted_send_result};

/// The payload cap per attack (the sends budget bounds it as well).
pub const INTRUDER_MAX_PAYLOADS: usize = 64;

/// The shown cut of a payload in the results table.
const PAYLOAD_SHOWN: usize = 60;

/// Args: `https`, `host`, `port`, the template as either `request_b64`
/// (standard base64) or `request` (UTF-8 text; every LF becomes CRLF),
/// with positions between `§` marks, `payloads` (array of strings), and
/// optional `attack_type` and `payload_sets`, and optional `grep` (a
/// string; matching responses are flagged).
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
    let strings = |v: &serde_json::Value| -> Vec<String> {
        v.as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    };
    let kind = match args.get("attack_type").and_then(serde_json::Value::as_str) {
        None | Some("sniper") => AttackType::Sniper,
        Some("battering_ram") => AttackType::BatteringRam,
        Some("pitchfork") => AttackType::Pitchfork,
        Some("cluster_bomb") => AttackType::ClusterBomb,
        Some(other) => {
            return reject(
                "bad_args",
                format!(
                    "intruder.attack: unknown attack_type '{other}' (sniper, battering_ram, pitchfork, cluster_bomb)"
                ),
            );
        }
    };
    // `payload_sets` gives one set per position (Pitchfork, Cluster bomb);
    // `payloads` is the single set of the other two types.
    let mut sets: Vec<Vec<String>> = args
        .get("payload_sets")
        .and_then(serde_json::Value::as_array)
        .map(|a| a.iter().map(strings).collect())
        .unwrap_or_default();
    if sets.is_empty() {
        let payloads = args.get("payloads").map(strings).unwrap_or_default();
        if payloads.is_empty() {
            return reject(
                "bad_args",
                "intruder.attack needs a payloads array of strings".into(),
            );
        }
        sets.push(payloads);
    }
    if sets.iter().any(|s| s.len() > INTRUDER_MAX_PAYLOADS) {
        return reject(
            "bad_args",
            format!("intruder.attack takes at most {INTRUDER_MAX_PAYLOADS} payloads"),
        );
    }
    let parsed = match Template::parse(&template) {
        Ok(t) => t,
        Err(e) => return reject("bad_args", format!("intruder.attack: {e}")),
    };
    let positions = parsed.positions();
    if positions == 0 {
        return reject(
            "bad_args",
            "the template marks no position: put the value to replace between § marks".into(),
        );
    }
    let lens: Vec<usize> = sets.iter().map(Vec::len).collect();
    let needed = match intruder::count(kind, positions, &lens) {
        Some(n) if sets.len() >= kind.sets_needed(positions) => n,
        _ => {
            return reject(
                "bad_args",
                format!(
                    "a {} attack on {positions} position(s) needs {} payload set(s); {} given",
                    kind.label(),
                    kind.sets_needed(positions),
                    sets.len()
                ),
            );
        }
    };
    if needed > remaining_sends as usize {
        return reject(
            "over_budget",
            format!(
                "the attack needs {needed} requests ({positions} position(s), {} attack) and {remaining_sends} sends remain; send fewer payloads",
                kind.label()
            ),
        );
    }
    let attacks = match intruder::requests(&parsed, kind, &sets, needed) {
        Ok(a) => a,
        Err(e) => return reject("bad_args", format!("intruder.attack: {e}")),
    };
    let grep = args
        .get("grep")
        .and_then(serde_json::Value::as_str)
        .filter(|g| !g.is_empty())
        .map(str::to_string);
    let mut rows = String::new();
    let mut history = Vec::new();
    let mut sent = 0u32;
    for (i, attack) in attacks.iter().enumerate() {
        if ctx.cancel.load(Ordering::SeqCst) {
            rows.push_str("(cancelled: the rest of the attack was not sent)\n");
            break;
        }
        let k = i + 1;
        let request = util::update_content_length(attack.request.as_bytes());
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
        rows.push_str(&format!(
            "{k} {} -> {} status {status}, {len} bytes{}{}\n",
            placed(&attack.payloads),
            out.result,
            if hit { ", grep match" } else { "" },
            entry
                .as_ref()
                .map(|e| format!(", exchange #{}", e.id))
                .unwrap_or_default(),
        ));
        history.extend(out.history);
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

/// The payloads of one request as the results table shows them: a Sniper
/// row keeps its `pos N payload "x"` form, the other types list every
/// position.
fn placed(payloads: &[Option<String>]) -> String {
    let shown = |p: &str| -> String { p.chars().take(PAYLOAD_SHOWN).collect() };
    let set: Vec<(usize, &str)> = payloads
        .iter()
        .enumerate()
        .filter_map(|(i, p)| p.as_deref().map(|p| (i, p)))
        .collect();
    match set.as_slice() {
        [(pos, payload)] if payloads.len() > 1 || set.len() == payloads.len() => {
            format!("pos {} payload {:?}", pos + 1, shown(payload))
        }
        _ => format!(
            "payloads [{}]",
            set.iter()
                .map(|(_, p)| format!("{:?}", shown(p)))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows(kind: AttackType, sets: &[&[&str]]) -> Vec<String> {
        let template = Template::parse("GET /?a=§1§&b=§2§ HTTP/1.1\r\n\r\n").unwrap();
        let sets: Vec<Vec<String>> = sets
            .iter()
            .map(|s| s.iter().map(|p| p.to_string()).collect())
            .collect();
        intruder::requests(&template, kind, &sets, 100)
            .unwrap()
            .iter()
            .map(|a| format!("{} | {}", placed(&a.payloads), a.request.trim_end()))
            .collect()
    }

    #[test]
    fn sniper_places_each_payload_in_one_position() {
        assert_eq!(
            rows(AttackType::Sniper, &[&["X"]]),
            [
                "pos 1 payload \"X\" | GET /?a=X&b=2 HTTP/1.1",
                "pos 2 payload \"X\" | GET /?a=1&b=X HTTP/1.1",
            ]
        );
    }

    #[test]
    fn the_other_attack_types_fill_every_position() {
        assert_eq!(
            rows(AttackType::BatteringRam, &[&["X"]]),
            ["payloads [\"X\", \"X\"] | GET /?a=X&b=X HTTP/1.1"]
        );
        assert_eq!(
            rows(AttackType::Pitchfork, &[&["p", "q"], &["r"]]),
            ["payloads [\"p\", \"r\"] | GET /?a=p&b=r HTTP/1.1"]
        );
        assert_eq!(
            rows(AttackType::ClusterBomb, &[&["p", "q"], &["r", "s"]]).len(),
            4
        );
    }
}
