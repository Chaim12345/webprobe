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

/// One payload set from a `payload_generators` entry: `numbers` (`from`,
/// `to`, optional `step` and `min_digits`, `hex`), `brute_forcer`
/// (`charset`, `min_len`, `max_len`), `character_blocks` (`base`,
/// `min_len`, `max_len`, optional `step`), `null` (`count`) or `list`
/// (`items`). Sources that read a file or call an extension are not
/// offered here: the caller names the payloads, not a path. The size is
/// checked before anything is generated.
/// Why a `payload_generators` entry was refused, in words for the caller.
#[derive(Debug)]
struct GeneratorError(String);

impl std::fmt::Display for GeneratorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn generated_set(spec: &serde_json::Value) -> Result<Vec<String>, GeneratorError> {
    use webprobe_intruder::intruder::{NumText, NumberBase, PayloadSource};
    let text = |key: &str| spec.get(key).and_then(serde_json::Value::as_str);
    let number = |key: &str| spec.get(key).and_then(serde_json::Value::as_u64);
    let size = |key: &str| number(key).and_then(|n| usize::try_from(n).ok());
    // A bound given as a number or as text. With `hex`, bounds and step are
    // hex text as in Burp ("a" to "14"), so pass them as strings.
    let bound = |key: &str| -> Option<NumText> {
        match spec.get(key)? {
            serde_json::Value::Number(n) => Some(NumText(n.to_string())),
            serde_json::Value::String(s) => Some(NumText(s.clone())),
            _ => None,
        }
    };
    let kind =
        text("type").ok_or_else(|| GeneratorError("a payload generator needs a type".into()))?;
    let need = |what: &str| GeneratorError(format!("the {kind} generator needs {what}"));
    let source = match kind {
        "numbers" => PayloadSource::Numbers {
            random: false,
            from: bound("from").ok_or_else(|| need("from and to"))?,
            to: bound("to").ok_or_else(|| need("from and to"))?,
            step: bound("step").unwrap_or_else(|| NumText("1".into())),
            how_many: 0,
            base: if spec.get("hex").and_then(serde_json::Value::as_bool) == Some(true) {
                NumberBase::Hex
            } else {
                NumberBase::Decimal
            },
            min_digits: size("min_digits").unwrap_or(1),
            max_int_digits: 127,
            fraction_digits: 0,
            max_fraction_digits: 0,
        },
        "brute_forcer" => PayloadSource::BruteForcer {
            charset: text("charset")
                .ok_or_else(|| need("charset, min_len and max_len"))?
                .into(),
            min_len: size("min_len").ok_or_else(|| need("charset, min_len and max_len"))?,
            max_len: size("max_len").ok_or_else(|| need("charset, min_len and max_len"))?,
        },
        "character_blocks" => PayloadSource::CharacterBlocks {
            base: text("base")
                .ok_or_else(|| need("base, min_len and max_len"))?
                .into(),
            min_len: size("min_len").ok_or_else(|| need("base, min_len and max_len"))?,
            max_len: size("max_len").ok_or_else(|| need("base, min_len and max_len"))?,
            step: size("step").unwrap_or(1).max(1),
        },
        "null" => PayloadSource::NullPayloads {
            count: size("count").ok_or_else(|| need("count"))?,
            indefinite: false,
        },
        "list" => PayloadSource::SimpleList {
            items: spec
                .get("items")
                .and_then(serde_json::Value::as_array)
                .ok_or_else(|| need("items"))?
                .iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect(),
        },
        other => {
            return Err(GeneratorError(format!(
                "unknown payload generator '{other}' (numbers, brute_forcer, character_blocks, null, list)"
            )));
        }
    };
    let count = source.len();
    if count == 0 {
        return Err(GeneratorError(format!(
            "the {kind} generator makes no payloads"
        )));
    }
    if count > INTRUDER_MAX_PAYLOADS {
        return Err(GeneratorError(format!(
            "the {kind} generator makes {count} payloads; intruder.attack takes at most {INTRUDER_MAX_PAYLOADS}"
        )));
    }
    Ok(source.generate())
}

/// The shown cut of a payload in the results table.
const PAYLOAD_SHOWN: usize = 60;

/// Args: `https`, `host`, `port`, the template as either `request_b64`
/// (standard base64) or `request` (UTF-8 text; every LF becomes CRLF),
/// with positions between `§` marks, `payloads` (array of strings), and
/// optional `attack_type`, `payload_sets` and `payload_generators` (see
/// [`generated_set`]), and optional `grep` (a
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
    // `payload_generators` builds each set here, in place of both.
    if let Some(generators) = args
        .get("payload_generators")
        .and_then(serde_json::Value::as_array)
        .filter(|g| !g.is_empty())
    {
        sets.clear();
        for spec in generators {
            match generated_set(spec) {
                Ok(set) => sets.push(set),
                Err(e) => return reject("bad_args", format!("intruder.attack: {e}")),
            }
        }
    }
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

    #[test]
    fn payload_generators_build_sets_and_refuse_what_is_too_big_or_unsafe() {
        use serde_json::json;
        assert_eq!(
            generated_set(&json!({"type": "numbers", "from": 8, "to": "11", "min_digits": 2}))
                .unwrap(),
            ["08", "09", "10", "11"]
        );
        assert_eq!(
            generated_set(
                &json!({"type": "numbers", "from": "a", "to": "14", "step": "5", "hex": true})
            )
            .unwrap(),
            ["a", "f", "14"]
        );
        assert_eq!(
            generated_set(
                &json!({"type": "brute_forcer", "charset": "ab", "min_len": 1, "max_len": 2})
            )
            .unwrap(),
            ["a", "b", "aa", "ba", "ab", "bb"]
        );
        assert_eq!(
            generated_set(&json!({"type": "character_blocks", "base": "A", "min_len": 2, "max_len": 6, "step": 2}))
                .unwrap(),
            ["AA", "AAAA", "AAAAAA"]
        );
        assert_eq!(
            generated_set(&json!({"type": "null", "count": 2})).unwrap(),
            ["", ""]
        );
        assert_eq!(
            generated_set(&json!({"type": "list", "items": ["x", "y"]})).unwrap(),
            ["x", "y"]
        );
        // Too many is refused before anything is generated.
        let big = generated_set(
            &json!({"type": "brute_forcer", "charset": "abcdefgh", "min_len": 8, "max_len": 8}),
        );
        assert!(big.unwrap_err().0.contains("at most 64"));
        // No generator reads a file or calls an extension.
        for kind in ["runtime_file", "RuntimeFile", "extension"] {
            let refused = generated_set(&json!({"type": kind, "path": "/etc/passwd"}));
            assert!(refused.unwrap_err().0.contains("unknown payload generator"));
        }
        assert!(generated_set(&json!({"type": "numbers", "from": 1})).is_err());
        assert!(generated_set(&json!({"type": "list", "items": []})).is_err());
    }
}
