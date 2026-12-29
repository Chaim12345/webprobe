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

use webprobe_intruder::byte_text;
use webprobe_intruder::intruder::{self, AttackType, Template};

use crate::net::Shared;

use super::send::{SendContext, send_request};
use super::{ToolResult, counted_send_result};

/// The payload cap per attack (the sends budget bounds it as well).
pub const INTRUDER_MAX_PAYLOADS: usize = 64;
/// The longest fixed delay between two requests of an attack.
const INTRUDER_MAX_DELAY_MS: u64 = 2000;

/// The longest payload a generator may make, and the most padding digits.
const GENERATED_PAYLOAD_MAX_BYTES: usize = 64 * 1024;
const GENERATED_MIN_DIGITS_MAX: usize = 64;
/// The longest string the ECB block shuffler cuts into blocks.
const GENERATED_SHUFFLE_BASE_MAX_CHARS: usize = 1024;
/// The longest item of a generator that makes several payloads an item.
const GENERATOR_ITEM_MAX_BYTES: usize = 64;
/// The longest text argument of a processing rule.
const PROCESSING_TEXT_MAX_BYTES: usize = 256;

/// The most requests a recursive grep walk may be asked for: it cannot be
/// counted ahead, so the caller names a bound.
const RECURSIVE_MAX_REQUESTS: usize = INTRUDER_MAX_PAYLOADS;
/// The longest extracted value a recursive grep carries, Burp's default
/// Grep - Extract cut.
const RECURSIVE_EXTRACT_MAX_DEFAULT: usize = 100;

/// A payload set that is not a list made ahead: it takes another
/// position's payload, or it is driven by the responses.
#[derive(Debug, Clone)]
enum Special {
    /// `copy_other`: the payload of another (1-based) position.
    Copy(usize),
    /// `recursive_grep`: each payload is extracted from the previous
    /// response; the walk sends at most `max_requests` requests.
    Recursive {
        initial: String,
        extract: crate::intruder_run::GrepExtract,
        stop_on_duplicate: bool,
        max_requests: usize,
    },
}

/// `copy_other` (`from_position`, 1-based) or `recursive_grep`
/// (`initial`, `extract` as `{regex}` with one capture group or
/// `{after, until}`, optional `case_sensitive`, `exclude_headers`,
/// `max_len`, `stop_on_duplicate` and the walk's bound `max_requests`).
/// `None` for every other generator type.
fn special_set(spec: &serde_json::Value) -> Result<Option<Special>, GeneratorError> {
    use crate::intruder_run::{ExtractEnd, ExtractItem, ExtractStart, GrepExtract};
    let text = |v: &serde_json::Value, key: &str| {
        v.get(key)
            .and_then(serde_json::Value::as_str)
            .map(str::to_string)
    };
    let flag = |v: &serde_json::Value, key: &str| v.get(key).and_then(serde_json::Value::as_bool);
    let size = |key: &str| {
        spec.get(key)
            .and_then(serde_json::Value::as_u64)
            .and_then(|n| usize::try_from(n).ok())
    };
    match spec.get("type").and_then(serde_json::Value::as_str) {
        Some("copy_other") => {
            let from = size("from_position").filter(|n| *n >= 1).ok_or_else(|| {
                GeneratorError(
                    "the copy_other generator needs from_position, a position from 1".into(),
                )
            })?;
            Ok(Some(Special::Copy(from)))
        }
        Some("recursive_grep") => {
            let need =
                |what: &str| GeneratorError(format!("the recursive_grep generator needs {what}"));
            let initial =
                text(spec, "initial").ok_or_else(|| need("initial, the first payload"))?;
            if initial.len() > GENERATED_PAYLOAD_MAX_BYTES {
                return Err(need(&format!(
                    "an initial payload of at most {GENERATED_PAYLOAD_MAX_BYTES} bytes"
                )));
            }
            let max_requests = size("max_requests")
                .filter(|n| (1..=RECURSIVE_MAX_REQUESTS).contains(n))
                .ok_or_else(|| need(&format!("max_requests, 1 to {RECURSIVE_MAX_REQUESTS}")))?;
            let extract = spec
                .get("extract")
                .filter(|e| e.is_object())
                .ok_or_else(|| {
                    need("extract: {regex} with one capture group, or {after, until}")
                })?;
            let short =
                |value: Option<String>, what: &str| -> Result<Option<String>, GeneratorError> {
                    match value {
                        Some(v) if v.len() > PROCESSING_TEXT_MAX_BYTES => Err(need(&format!(
                            "an extract {what} of at most {PROCESSING_TEXT_MAX_BYTES} bytes"
                        ))),
                        other => Ok(other),
                    }
                };
            let regex = short(text(extract, "regex"), "regex")?;
            let after = short(text(extract, "after"), "after")?;
            let until = short(text(extract, "until"), "until")?;
            let case_sensitive = flag(extract, "case_sensitive").unwrap_or(false);
            let item = match (regex, after, until) {
                (Some(regex), None, None) => {
                    if regex::Regex::new(&regex)
                        .map(|r| r.captures_len())
                        .unwrap_or(0)
                        < 2
                    {
                        return Err(need(
                            "an extract regex that compiles and has a capture group",
                        ));
                    }
                    ExtractItem {
                        regex: Some(regex),
                        case_sensitive,
                        exclude_headers: flag(extract, "exclude_headers").unwrap_or(false),
                        ..ExtractItem::default()
                    }
                }
                (None, Some(after), Some(until)) if !after.is_empty() && !until.is_empty() => {
                    ExtractItem {
                        start: ExtractStart::After(after),
                        end: ExtractEnd::Delimiter(until),
                        regex: None,
                        case_sensitive,
                        exclude_headers: flag(extract, "exclude_headers").unwrap_or(false),
                    }
                }
                _ => {
                    return Err(need(
                        "extract as either {regex} or non-empty {after, until}, not both",
                    ));
                }
            };
            let max_len = match extract.get("max_len") {
                None | Some(serde_json::Value::Null) => RECURSIVE_EXTRACT_MAX_DEFAULT,
                Some(v) => v
                    .as_u64()
                    .and_then(|n| usize::try_from(n).ok())
                    .filter(|n| (1..=GENERATED_PAYLOAD_MAX_BYTES).contains(n))
                    .ok_or_else(|| {
                        need(&format!(
                            "an extract max_len of 1 to {GENERATED_PAYLOAD_MAX_BYTES}"
                        ))
                    })?,
            };
            Ok(Some(Special::Recursive {
                initial,
                extract: GrepExtract {
                    enabled: true,
                    items: vec![item],
                    max_len,
                },
                stop_on_duplicate: flag(spec, "stop_on_duplicate").unwrap_or(true),
                max_requests,
            }))
        }
        _ => Ok(None),
    }
}

/// Why a `payload_generators` entry was refused, in words for the caller.
#[derive(Debug)]
struct GeneratorError(String);

impl std::fmt::Display for GeneratorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// One payload set from a `payload_generators` entry: `numbers` (whole
/// `from` and `to`, optional `step` and `min_digits`, `hex`),
/// `brute_forcer` (`charset`, `min_len`, `max_len`), `character_blocks`
/// (`base`, `min_len`, `max_len`, optional `step`), `null` (`count`) or
/// `list` (`items`), or `dates` (`from` and `to` as YYYY-MM-DD, optional
/// `step`, `unit` and a java.time `format` or Burp `preset`),
/// `ecb_block_shuffler` (`base`, `block_size`, optional `hex` and `extra`)
/// or `illegal_unicode` (`items`, `max_encodings`, optional `match_char`,
/// `replace_char`, `max_bytes` and Burp's six switches) or
/// `predefined_list` (`name` of a built-in list, optional `start` and
/// `count`). Sources that read a file or call an extension are not
/// offered here: the caller names the payloads, not a path.
///
/// The caller is an agent over the API, so the count and the payload
/// length are worked out from the arguments and refused here, before a
/// payload source is built: the sources themselves count by generating.
fn generated_set(spec: &serde_json::Value) -> Result<Vec<String>, GeneratorError> {
    use webprobe_intruder::intruder::{NumText, NumberBase, PayloadSource};
    let text = |key: &str| spec.get(key).and_then(serde_json::Value::as_str);
    let size = |key: &str| {
        spec.get(key)
            .and_then(serde_json::Value::as_u64)
            .and_then(|n| usize::try_from(n).ok())
    };
    let kind =
        text("type").ok_or_else(|| GeneratorError("a payload generator needs a type".into()))?;
    let need = |what: &str| GeneratorError(format!("the {kind} generator needs {what}"));
    let too_many = |count: u128| {
        GeneratorError(format!(
            "the {kind} generator makes {count} payloads; intruder.attack takes at most {INTRUDER_MAX_PAYLOADS}"
        ))
    };
    let too_long = || {
        GeneratorError(format!(
            "the {kind} generator makes a payload over {GENERATED_PAYLOAD_MAX_BYTES} bytes"
        ))
    };
    let none = || GeneratorError(format!("the {kind} generator makes no payloads"));
    let cap = INTRUDER_MAX_PAYLOADS as u128;
    // The item lists of the generators that vary each item: few and short,
    // because one item makes many payloads.
    let short_strings = |value: &serde_json::Value| -> Result<Vec<String>, GeneratorError> {
        value
            .as_array()
            .filter(|a| a.len() <= INTRUDER_MAX_PAYLOADS)
            .and_then(|a| {
                a.iter()
                    .map(|v| {
                        v.as_str()
                            .filter(|s| s.len() <= GENERATOR_ITEM_MAX_BYTES)
                            .map(str::to_string)
                    })
                    .collect::<Option<Vec<String>>>()
            })
            .ok_or_else(|| {
                need(&format!(
                    "lists of at most {INTRUDER_MAX_PAYLOADS} strings of at most {GENERATOR_ITEM_MAX_BYTES} bytes"
                ))
            })
    };
    let short_items = |key: &str| -> Result<Vec<String>, GeneratorError> {
        let items = short_strings(spec.get(key).ok_or_else(|| need(key))?)?;
        if items.is_empty() {
            return Err(none());
        }
        Ok(items)
    };
    let source = match kind {
        "numbers" => {
            let hex = spec.get("hex").and_then(serde_json::Value::as_bool) == Some(true);
            // A whole number given as a JSON number or as text; with
            // `hex` the text is hex, as in Burp ("a" to "14").
            let bound = |key: &str| -> Option<Result<(i128, String), GeneratorError>> {
                let raw = match spec.get(key)? {
                    serde_json::Value::Number(n) => n.to_string(),
                    serde_json::Value::String(s) => s.trim().to_string(),
                    _ => String::new(),
                };
                let read = if hex {
                    u64::from_str_radix(&raw, 16).ok().map(i128::from)
                } else {
                    raw.parse::<i64>().ok().map(i128::from)
                };
                Some(read.map(|n| (n, raw)).ok_or_else(|| {
                    GeneratorError(format!(
                        "the numbers generator takes whole numbers; {key} is not one"
                    ))
                }))
            };
            let (from, from_text) = bound("from").ok_or_else(|| need("from and to"))??;
            let (to, to_text) = bound("to").ok_or_else(|| need("from and to"))??;
            let (step, step_text) = bound("step").unwrap_or_else(|| Ok((1, "1".into())))?;
            let min_digits = size("min_digits").unwrap_or(1);
            if min_digits > GENERATED_MIN_DIGITS_MAX {
                return Err(GeneratorError(format!(
                    "the numbers generator pads to at most {GENERATED_MIN_DIGITS_MAX} digits"
                )));
            }
            let count = if step > 0 && to >= from {
                ((to - from) / step + 1) as u128
            } else if step < 0 && to <= from {
                ((from - to) / -step + 1) as u128
            } else {
                0
            };
            if count == 0 {
                return Err(none());
            }
            if count > cap {
                return Err(too_many(count));
            }
            PayloadSource::Numbers {
                random: false,
                from: NumText(from_text),
                to: NumText(to_text),
                step: NumText(step_text),
                how_many: 0,
                base: if hex {
                    NumberBase::Hex
                } else {
                    NumberBase::Decimal
                },
                min_digits,
                max_int_digits: 127,
                fraction_digits: 0,
                max_fraction_digits: 0,
            }
        }
        "brute_forcer" => {
            let charset = text("charset").ok_or_else(|| need("charset, min_len and max_len"))?;
            let min_len = size("min_len").ok_or_else(|| need("charset, min_len and max_len"))?;
            let max_len = size("max_len").ok_or_else(|| need("charset, min_len and max_len"))?;
            let symbols = charset.chars().count() as u128;
            if symbols == 0 || min_len == 0 || max_len < min_len {
                return Err(none());
            }
            // Even a one-symbol charset makes one payload a length, so
            // more lengths than the cap is already too many.
            if max_len - min_len >= INTRUDER_MAX_PAYLOADS {
                return Err(too_many((max_len - min_len) as u128 + 1));
            }
            if max_len > GENERATED_PAYLOAD_MAX_BYTES / 4 {
                return Err(too_long());
            }
            let mut count: u128 = 0;
            for len in min_len..=max_len {
                let of_len = u32::try_from(len)
                    .ok()
                    .and_then(|len| symbols.checked_pow(len))
                    .unwrap_or(u128::MAX);
                count = count.saturating_add(of_len);
                if count > cap {
                    return Err(too_many(count));
                }
            }
            PayloadSource::BruteForcer {
                charset: charset.into(),
                min_len,
                max_len,
            }
        }
        "character_blocks" => {
            let base = text("base").ok_or_else(|| need("base, min_len and max_len"))?;
            let min_len = size("min_len").ok_or_else(|| need("base, min_len and max_len"))?;
            let max_len = size("max_len").ok_or_else(|| need("base, min_len and max_len"))?;
            let step = size("step").unwrap_or(1).max(1);
            if base.is_empty() || max_len < min_len {
                return Err(none());
            }
            // A block is cut to its length in characters, four bytes each
            // at most.
            if max_len > GENERATED_PAYLOAD_MAX_BYTES / 4 {
                return Err(too_long());
            }
            let count = ((max_len - min_len) / step) as u128 + 1;
            if count > cap {
                return Err(too_many(count));
            }
            PayloadSource::CharacterBlocks {
                base: base.into(),
                min_len,
                max_len,
                step,
            }
        }
        "null" => {
            let count = size("count").ok_or_else(|| need("count"))?;
            if count == 0 {
                return Err(none());
            }
            if count > INTRUDER_MAX_PAYLOADS {
                return Err(too_many(count as u128));
            }
            PayloadSource::NullPayloads {
                count,
                indefinite: false,
            }
        }
        "list" => {
            let items = spec
                .get("items")
                .and_then(serde_json::Value::as_array)
                .ok_or_else(|| need("items"))?;
            if items.is_empty() {
                return Err(none());
            }
            if items.len() > INTRUDER_MAX_PAYLOADS {
                return Err(too_many(items.len() as u128));
            }
            let items = items
                .iter()
                .map(|v| v.as_str().map(str::to_string))
                .collect::<Option<Vec<String>>>()
                .ok_or_else(|| need("items that are all strings"))?;
            PayloadSource::SimpleList { items }
        }
        "predefined_list" => {
            // Built-in lists only: a custom directory is a path, and the
            // caller names no paths.
            let name = text("name").ok_or_else(|| need("name, a predefined payload list"))?;
            let entries = webprobe_support::payload_lists::built_in(name).ok_or_else(|| {
                let names: Vec<&str> = webprobe_support::payload_lists::built_in_names().collect();
                GeneratorError(format!(
                    "there is no predefined payload list '{name}' ({})",
                    names.join(", ")
                ))
            })?;
            let items: Vec<String> = entries
                .into_iter()
                .skip(size("start").unwrap_or(0))
                .take(size("count").unwrap_or(usize::MAX))
                .collect();
            if items.is_empty() {
                return Err(none());
            }
            // Refused rather than cut: a silently shortened list would read
            // as a whole one.
            if items.len() > INTRUDER_MAX_PAYLOADS {
                return Err(GeneratorError(format!(
                    "the list '{name}' gives {} payloads; intruder.attack takes at most {INTRUDER_MAX_PAYLOADS}, so pass start (from 0) and count",
                    items.len()
                )));
            }
            PayloadSource::SimpleList { items }
        }
        "case_modification" => {
            let flag = |key: &str| spec.get(key).and_then(serde_json::Value::as_bool) == Some(true);
            let mut source = PayloadSource::CaseModification {
                items: short_items("items")?,
                no_change: flag("no_change"),
                lower: flag("lower"),
                upper: flag("upper"),
                propername: flag("propername"),
                proper_name: flag("proper_name"),
            };
            // With no switch named, all of Burp's five are on.
            if let PayloadSource::CaseModification {
                no_change,
                lower,
                upper,
                propername,
                proper_name,
                ..
            } = &mut source
                && !(*no_change || *lower || *upper || *propername || *proper_name)
            {
                (*no_change, *lower, *upper, *propername, *proper_name) =
                    (true, true, true, true, true);
            }
            source
        }
        "custom_iterator" => {
            let lists = spec
                .get("lists")
                .and_then(serde_json::Value::as_array)
                .filter(|l| !l.is_empty() && l.len() <= 8)
                .ok_or_else(|| need("lists (one to eight lists of strings)"))?
                .iter()
                .map(short_strings)
                .collect::<Result<Vec<_>, _>>()?;
            let separators = match spec.get("separators") {
                None | Some(serde_json::Value::Null) => Vec::new(),
                Some(v) => short_strings(v)?,
            };
            if separators.len() > lists.len() {
                return Err(need("no more separators than lists"));
            }
            // Every combination of the non-empty lists.
            let mut count: u128 = 1;
            for list in &lists {
                let used = list.iter().filter(|s| !s.is_empty()).count() as u128;
                count = count.saturating_mul(used.max(1));
            }
            if count > cap {
                return Err(too_many(count));
            }
            PayloadSource::CustomIterator { lists, separators }
        }
        "character_substitution" => {
            let rules = match spec.get("rules") {
                None | Some(serde_json::Value::Null) => intruder::default_substitutions(),
                Some(serde_json::Value::Object(map)) if map.len() <= 64 => map
                    .iter()
                    .map(|(from, to)| {
                        to.as_str()
                            .filter(|to| from.chars().count() == 1 && to.chars().count() == 1)
                            .map(|to| (from.clone(), to.to_string()))
                    })
                    .collect::<Option<Vec<_>>>()
                    .ok_or_else(|| need("rules as an object of one character to one character"))?,
                Some(_) => {
                    return Err(need("rules as an object of one character to one character"));
                }
            };
            let items = short_items("items")?;
            // An item makes two to the power of its substitutable
            // characters; six of them already reach the cap.
            let case_sensitive = spec
                .get("case_sensitive")
                .and_then(serde_json::Value::as_bool)
                == Some(true);
            let substitutes = |c: char| {
                rules.iter().any(|(from, _)| {
                    from.chars().next().is_some_and(|f| {
                        if case_sensitive {
                            f == c
                        } else {
                            f.eq_ignore_ascii_case(&c)
                        }
                    })
                })
            };
            let widest = items
                .iter()
                .map(|item| item.chars().filter(|c| substitutes(*c)).count())
                .max()
                .unwrap_or(0);
            if widest > 6 {
                return Err(too_many(1u128 << widest.min(100)));
            }
            PayloadSource::CharacterSubstitution {
                items,
                rules,
                case_sensitive: spec
                    .get("case_sensitive")
                    .and_then(serde_json::Value::as_bool)
                    == Some(true),
            }
        }
        "username_generator" => {
            let max_per_item = size("max_per_item").unwrap_or(8);
            if max_per_item == 0 || max_per_item > INTRUDER_MAX_PAYLOADS {
                return Err(need("max_per_item from 1 to 64"));
            }
            PayloadSource::UsernameGenerator {
                items: short_items("items")?,
                max_per_item,
            }
        }
        "character_frobber" | "bit_flipper" => {
            // The frobber makes a payload a character; the bit flipper
            // eight a byte (a hex pair with `hex`).
            let hex = spec.get("hex").and_then(serde_json::Value::as_bool) == Some(true);
            let (most, what) = match (kind, hex) {
                ("character_frobber", _) => (INTRUDER_MAX_PAYLOADS, "a base of 1 to 64 characters"),
                (_, true) => (16, "a base of 1 to 8 bytes as hex pairs"),
                _ => (8, "a base of 1 to 8 characters"),
            };
            let base = text("base")
                .filter(|b| !b.is_empty() && b.chars().count() <= most)
                .ok_or_else(|| need(what))?;
            if kind == "character_frobber" {
                PayloadSource::CharacterFrobber {
                    base: Some(base.into()),
                }
            } else {
                PayloadSource::BitFlipper {
                    base: Some(base.into()),
                    hex,
                    mask: 0xFF,
                }
            }
        }
        "ecb_block_shuffler" => {
            // A block of the base or of an extra string, put in at each
            // block boundary of the base.
            let hex = spec.get("hex").and_then(serde_json::Value::as_bool) == Some(true);
            let block_size = size("block_size")
                .filter(|n| (1..=GENERATOR_ITEM_MAX_BYTES).contains(n))
                .ok_or_else(|| need("block_size from 1 to 64"))?;
            let width = if hex { block_size * 2 } else { block_size };
            let long = |s: &str| s.chars().count() > GENERATED_SHUFFLE_BASE_MAX_CHARS;
            let base = text("base")
                .filter(|b| !b.is_empty() && !long(b))
                .ok_or_else(|| need("a base of 1 to 1024 characters"))?;
            let extra: Vec<String> = match spec.get("extra") {
                None => Vec::new(),
                Some(v) => v
                    .as_array()
                    .filter(|a| a.len() <= INTRUDER_MAX_PAYLOADS)
                    .and_then(|a| {
                        a.iter()
                            .map(|v| v.as_str().filter(|s| !long(s)).map(str::to_string))
                            .collect::<Option<Vec<String>>>()
                    })
                    .ok_or_else(|| {
                        need("extra as at most 64 strings of at most 1024 characters")
                    })?,
            };
            // The source's own count: each distinct block at each boundary.
            let blocks_of = |s: &str| s.chars().count() / width;
            let distinct: std::collections::BTreeSet<Vec<char>> = std::iter::once(base)
                .chain(extra.iter().map(String::as_str))
                .flat_map(|s| {
                    let chars: Vec<char> = s.chars().collect();
                    chars
                        .chunks_exact(width)
                        .map(<[char]>::to_vec)
                        .collect::<Vec<_>>()
                })
                .collect();
            let count = (blocks_of(base) as u128 + 1) * distinct.len() as u128;
            if count > cap {
                return Err(too_many(count));
            }
            PayloadSource::EcbBlockShuffler {
                base: Some(base.into()),
                hex,
                block_size,
                extra,
            }
        }
        "illegal_unicode" => {
            let flag = |key: &str| spec.get(key).and_then(serde_json::Value::as_bool);
            let one_char = |key: &str, default: &str| match spec.get(key) {
                None => Ok(default.to_string()),
                Some(v) => v
                    .as_str()
                    .filter(|s| s.len() == 1)
                    .map(str::to_string)
                    .ok_or_else(|| need(&format!("{key} as one ASCII character"))),
            };
            let items = short_items("items")?;
            let max_bytes = match spec.get("max_bytes") {
                None => 2,
                Some(v) => v
                    .as_u64()
                    .filter(|n| (1..=6).contains(n))
                    .map(|n| n as u8)
                    .ok_or_else(|| need("max_bytes from 1 to 6"))?,
            };
            let max_encodings = size("max_encodings")
                .filter(|n| (1..=INTRUDER_MAX_PAYLOADS).contains(n))
                .ok_or_else(|| need("max_encodings from 1 to 64"))?;
            let source = PayloadSource::IllegalUnicode {
                items,
                match_char: one_char("match_char", "*")?,
                replace_char: one_char("replace_char", "/")?,
                max_bytes,
                max_encodings,
                illegal_utf8: flag("illegal_utf8") == Some(true),
                utf8_permute: flag("utf8_permute") == Some(true),
                illegal_hex: flag("illegal_hex") == Some(true),
                hex_permute: flag("hex_permute") == Some(true),
                percent_prefix: flag("percent_prefix") != Some(false),
                lowercase: flag("lowercase") != Some(false),
            };
            // Each item holding the match character makes one payload an
            // encoding; working the encodings out is a small, fixed cost.
            let PayloadSource::IllegalUnicode {
                items, match_char, ..
            } = &source
            else {
                return Err(none());
            };
            let matching = items
                .iter()
                .filter(|i| i.contains(match_char.as_str()))
                .count();
            let count = matching as u128 * source.illegal_encodings().len() as u128;
            if count > cap {
                return Err(too_many(count));
            }
            source
        }
        "dates" => {
            use webprobe_intruder::intruder::{DATE_PRESETS, DateText, DateUnit};
            let day = |key: &str| {
                text(key)
                    .map(|t| DateText(t.to_string()))
                    .and_then(|t| t.date().map(|d| (t, d)))
                    .filter(|(_, d)| (1..=9999).contains(&d.year()))
                    .ok_or_else(|| need(&format!("{key} as YYYY-MM-DD")))
            };
            let ((from, first), (to, last)) = (day("from")?, day("to")?);
            let step = match spec.get("step") {
                None => 1,
                Some(v) => v
                    .as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                    .filter(|n| *n > 0)
                    .ok_or_else(|| need("a whole step of 1 or more"))?,
            };
            // The fewest days one step of each unit covers, so the count
            // worked out here is never under what the source makes.
            let unit = match spec.get("unit") {
                None => "days",
                Some(v) => v.as_str().unwrap_or(""),
            };
            let (unit, least_days) = match unit {
                "days" => (DateUnit::Days, 1),
                "weeks" => (DateUnit::Weeks, 7),
                "months" => (DateUnit::Months, 28),
                "years" => (DateUnit::Years, 365),
                _ => return Err(need("unit as days, weeks, months or years")),
            };
            if last < first {
                return Err(none());
            }
            let span = (last - first).whole_days().unsigned_abs() as u128;
            let count = span / (step as u128 * least_days) + 1;
            if count > cap {
                return Err(too_many(count));
            }
            let preset = match spec.get("preset") {
                None => None,
                Some(v) => Some(
                    v.as_u64()
                        .filter(|n| (*n as usize) < DATE_PRESETS.len())
                        .map(|n| n as u8)
                        .ok_or_else(|| need("preset from 0 to 5"))?,
                ),
            };
            let format = match (preset, text("format")) {
                (Some(_), _) => String::new(),
                (None, Some(f)) if !f.is_empty() && f.len() <= GENERATOR_ITEM_MAX_BYTES => {
                    f.to_string()
                }
                (None, Some(_)) => return Err(need("a format of 1 to 64 bytes")),
                (None, None) => "yyyy-MM-dd".to_string(),
            };
            PayloadSource::Dates {
                from,
                to,
                step,
                unit,
                preset,
                format,
                step_secs: None,
            }
        }
        other => {
            return Err(GeneratorError(format!(
                "unknown payload generator '{other}' (dates, ecb_block_shuffler, illegal_unicode, numbers, brute_forcer, character_blocks, null, list, case_modification, custom_iterator, character_substitution, username_generator, character_frobber, bit_flipper, predefined_list)"
            )));
        }
    };
    let set = source.generate();
    if set.is_empty() {
        return Err(none());
    }
    if set.len() > INTRUDER_MAX_PAYLOADS {
        return Err(too_many(set.len() as u128));
    }
    if set.iter().any(|p| p.len() > GENERATED_PAYLOAD_MAX_BYTES) {
        return Err(too_long());
    }
    Ok(set)
}

/// The payload-processing rules of a `payload_processing` array, applied
/// in order to every payload set. Each entry is `{rule: NAME, ...}`:
/// `prefix`/`suffix` (`text`), `match_replace` (`regex`, `replacement`),
/// `substring` (`offset`, `length`), `reverse`, `lowercase`, `uppercase`,
/// `hash` (`algorithm`, as Burp names it), `base64_encode`,
/// `base64_decode`, `url_encode_all`, `url_encode_key`, `html_encode`,
/// `hex_encode`, `skip_if_matches` (`regex`) and `make_unique`. Rules
/// that reach a Collaborator server or an extension are not offered.
fn processing_rules(
    specs: &[serde_json::Value],
) -> Result<Vec<intruder::Processor>, GeneratorError> {
    use intruder::Processor;
    specs
        .iter()
        .map(|spec| {
            // Rule text is short: a replacement runs once per match.
            let text = |key: &str| {
                spec.get(key)
                    .and_then(serde_json::Value::as_str)
                    .filter(|t| t.len() <= PROCESSING_TEXT_MAX_BYTES)
            };
            let size = |key: &str| {
                spec.get(key)
                    .and_then(serde_json::Value::as_u64)
                    .and_then(|n| usize::try_from(n).ok())
            };
            let rule = text("rule")
                .ok_or_else(|| GeneratorError("a payload_processing entry needs a rule".into()))?;
            let need = |what: &str| {
                GeneratorError(format!(
                    "the {rule} rule needs {what} (text of at most {PROCESSING_TEXT_MAX_BYTES} bytes)"
                ))
            };
            Ok(match rule {
                "prefix" => Processor::AddPrefix(text("text").ok_or_else(|| need("text"))?.into()),
                "suffix" => Processor::AddSuffix(text("text").ok_or_else(|| need("text"))?.into()),
                "match_replace" => Processor::MatchReplace {
                    regex: text("regex")
                        .ok_or_else(|| need("regex and replacement"))?
                        .into(),
                    replacement: text("replacement")
                        .ok_or_else(|| need("regex and replacement"))?
                        .into(),
                },
                "substring" => Processor::SubstringLen {
                    offset: size("offset").ok_or_else(|| need("offset and length"))?,
                    length: size("length").ok_or_else(|| need("offset and length"))?,
                },
                "reverse" => Processor::Reverse,
                "lowercase" => Processor::Lowercase,
                "uppercase" => Processor::Uppercase,
                "hash" => {
                    let algorithm = text("algorithm").ok_or_else(|| need("algorithm"))?;
                    if webprobe_support::hash_list::by_label(algorithm).is_none() {
                        return Err(GeneratorError(format!(
                            "the hash rule does not know '{algorithm}' (names as Burp writes them: MD5, SHA-1, SHA-256, SHA-512, ...)"
                        )));
                    }
                    Processor::Hash(algorithm.into())
                }
                "base64_encode" => Processor::Base64Encode,
                "base64_decode" => Processor::Base64Decode,
                "url_encode_all" => Processor::UrlEncodeAll,
                "url_encode_key" => Processor::UrlEncodeKey,
                "html_encode" => Processor::HtmlEncode,
                "hex_encode" => Processor::HexEncode,
                "skip_if_matches" => Processor::SkipIfMatches {
                    regex: text("regex").ok_or_else(|| need("regex"))?.into(),
                },
                "make_unique" => Processor::MakeUnique { max: 0 },
                other => {
                    return Err(GeneratorError(format!(
                        "unknown payload_processing rule '{other}'"
                    )));
                }
            })
        })
        .collect()
}

/// The sets with `rules` applied; refused when a regex does not compile,
/// a set is left empty or a payload grows past the length limit. Each
/// rule runs on one payload at a time and its result is measured before
/// the next, so a replacement that multiplies a payload is stopped at one
/// payload's worth of memory.
fn processed_sets(
    mut sets: Vec<Vec<String>>,
    rules: &[intruder::Processor],
) -> Result<Vec<Vec<String>>, GeneratorError> {
    let too_long = || {
        GeneratorError(format!(
            "payload_processing makes a payload over {GENERATED_PAYLOAD_MAX_BYTES} bytes"
        ))
    };
    for (i, rule) in rules.iter().enumerate() {
        let one = std::slice::from_ref(rule);
        let compiled = intruder::CompiledRules::new(one)
            .map_err(|(_, e)| GeneratorError(format!("payload_processing rule {}: {e}", i + 1)))?;
        for set in &mut sets {
            let next = if matches!(rule, intruder::Processor::MakeUnique { .. }) {
                compiled.run_set(set)
            } else {
                let mut next = Vec::with_capacity(set.len());
                for payload in set.iter() {
                    for out in compiled.run_set(std::slice::from_ref(payload)) {
                        if out.len() > GENERATED_PAYLOAD_MAX_BYTES {
                            return Err(too_long());
                        }
                        next.push(out);
                    }
                }
                next
            };
            if next.is_empty() {
                return Err(GeneratorError(
                    "payload_processing leaves a payload set empty".into(),
                ));
            }
            *set = next;
        }
    }
    Ok(sets)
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
    // A `copy_other` or `recursive_grep` generator's set, by index; None
    // for a list made ahead.
    let mut special: Vec<Option<Special>> = Vec::new();
    // `payload_generators` builds each set here, in place of both.
    if args
        .get("payload_generators")
        .is_some_and(|g| !g.is_null() && !g.is_array())
    {
        return reject(
            "bad_args",
            "intruder.attack: payload_generators is an array, one generator per payload set"
                .to_string(),
        );
    }
    if let Some(generators) = args
        .get("payload_generators")
        .and_then(serde_json::Value::as_array)
        .filter(|g| !g.is_empty())
    {
        sets.clear();
        for spec in generators {
            match special_set(spec) {
                Ok(Some(special_set)) => {
                    sets.push(Vec::new());
                    special.push(Some(special_set));
                    continue;
                }
                Ok(None) => {}
                Err(e) => return reject("bad_args", format!("intruder.attack: {e}")),
            }
            match generated_set(spec) {
                Ok(set) => {
                    sets.push(set);
                    special.push(None);
                }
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
    special.resize(sets.len(), None);
    if sets.iter().any(|s| s.len() > INTRUDER_MAX_PAYLOADS) {
        return reject(
            "bad_args",
            format!("intruder.attack takes at most {INTRUDER_MAX_PAYLOADS} payloads"),
        );
    }
    // `payload_processing` runs on every set, after it is built. What it
    // is given is bounded first: a rule can multiply a payload's length.
    match args.get("payload_processing") {
        None | Some(serde_json::Value::Null) => {}
        Some(_)
            if sets.len() > INTRUDER_MAX_PAYLOADS
                || sets
                    .iter()
                    .flatten()
                    .any(|p| p.len() > GENERATED_PAYLOAD_MAX_BYTES) =>
        {
            return reject(
                "bad_args",
                format!(
                    "intruder.attack: payload_processing takes at most {INTRUDER_MAX_PAYLOADS} sets of payloads up to {GENERATED_PAYLOAD_MAX_BYTES} bytes"
                ),
            );
        }
        Some(serde_json::Value::Array(specs)) if specs.len() <= 32 => {
            // The rules run on the lists made ahead; a copied payload is
            // the source position's as placed, and a recursive grep's
            // payloads come from responses.
            let lists: Vec<Vec<String>> = sets
                .iter()
                .zip(&special)
                .filter(|(_, sp)| sp.is_none())
                .map(|(set, _)| set.clone())
                .collect();
            let mut lists =
                match processing_rules(specs).and_then(|rules| processed_sets(lists, &rules)) {
                    Ok(lists) => lists.into_iter(),
                    Err(e) => return reject("bad_args", format!("intruder.attack: {e}")),
                };
            for (set, sp) in sets.iter_mut().zip(&special) {
                if sp.is_none()
                    && let Some(next) = lists.next()
                {
                    *set = next;
                }
            }
        }
        Some(_) => {
            return reject(
                "bad_args",
                "intruder.attack: payload_processing is an array of at most 32 rules".into(),
            );
        }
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
    if sets.len() < kind.sets_needed(positions) {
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
    // The agent wrote the template: every tag in it is its own.
    let text_tags = Default::default();
    if let Err(e) = crate::conversion_tags::check_template(shared, &parsed, &text_tags) {
        return reject("bad_args", format!("intruder.attack: {e}"));
    }
    let sources: Vec<intruder::PayloadSource> = sets
        .iter()
        .zip(&special)
        .map(|(set, sp)| match sp {
            None => intruder::PayloadSource::SimpleList { items: set.clone() },
            Some(Special::Copy(from)) => intruder::PayloadSource::CopyOtherPayload {
                from_position: *from,
            },
            Some(Special::Recursive {
                initial,
                stop_on_duplicate,
                ..
            }) => intruder::PayloadSource::RecursiveGrep {
                initial: initial.clone(),
                extract_index: 0,
                stop_on_duplicate: *stop_on_duplicate,
            },
        })
        .collect();
    let specs = match intruder::resolve_specs(&parsed, kind, &sources) {
        Ok(specs) => specs,
        Err(e) => return reject("bad_args", format!("intruder.attack: {e}")),
    };
    // A recursive grep walk cannot be counted ahead: its bound is the
    // caller's `max_requests`, and the walk can end sooner.
    let recursive = special.iter().take(specs.len()).find_map(|sp| match sp {
        Some(Special::Recursive {
            extract,
            max_requests,
            ..
        }) => Some((extract.clone(), *max_requests)),
        _ => None,
    });
    let needed = match &recursive {
        Some((_, max_requests)) => *max_requests,
        None => match intruder::count_specs(kind, positions, &specs) {
            Some(n) => n,
            None => {
                return reject(
                    "bad_args",
                    "intruder.attack: the attack is too large to count".into(),
                );
            }
        },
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
    let mut walk = intruder::RecursiveWalk::new(kind, &specs);
    let attacks = if walk.is_some() {
        Vec::new()
    } else {
        match intruder::requests_specs(&parsed, kind, &specs, needed) {
            Ok(a) => a,
            Err(e) => return reject("bad_args", format!("intruder.attack: {e}")),
        }
    };
    let grep = args
        .get("grep")
        .and_then(serde_json::Value::as_str)
        .filter(|g| !g.is_empty())
        .map(str::to_string);
    // `delay_ms`: a resource pool's fixed delay between requests. The
    // requests already go one at a time.
    let delay = match args.get("delay_ms") {
        None | Some(serde_json::Value::Null) => std::time::Duration::ZERO,
        Some(v) => match v.as_u64().filter(|ms| *ms <= INTRUDER_MAX_DELAY_MS) {
            Some(ms) => std::time::Duration::from_millis(ms),
            None => {
                return reject(
                    "bad_args",
                    format!("intruder.attack: delay_ms is 0 to {INTRUDER_MAX_DELAY_MS}"),
                );
            }
        },
    };
    let pause = webprobe_support::cancel::CancelToken::new();
    let mut rows = String::new();
    let mut history = Vec::new();
    let mut sent = 0u32;
    for i in 0..needed {
        if ctx.cancel.load(Ordering::SeqCst) {
            rows.push_str("(cancelled: the rest of the attack was not sent)\n");
            break;
        }
        let attack = match walk.as_mut() {
            Some(w) => match w.next_attack(&parsed) {
                Some(a) => a,
                None => {
                    rows.push_str(
                        "(recursive grep: the walk ended: no value extracted, or a repeat)\n",
                    );
                    break;
                }
            },
            None => match attacks.get(i) {
                Some(a) => a.clone(),
                None => break,
            },
        };
        let k = i + 1;
        // Conversion tags, after the payloads are in place.
        let converted = if crate::conversion_tags::switched_on(
            shared,
            crate::conversion_tags::TagTool::Intruder,
        ) {
            let payloads: Vec<Option<&[u8]>> = attack
                .payloads
                .iter()
                .map(|p| p.as_deref().map(str::as_bytes))
                .collect();
            let placed_request =
                crate::conversion_tags::place_payloads(shared, &parsed, &payloads, &text_tags);
            crate::conversion_tags::prepare(
                shared,
                crate::conversion_tags::TagTool::Intruder,
                &placed_request,
                false,
            )
            .map(crate::conversion_tags::changed)
        } else {
            Ok(None)
        };
        let (request, expanded) = match converted {
            Ok(Some(out)) => (util::update_content_length(&out), true),
            Ok(None) => (
                util::update_content_length(&parsed.render_wire(&attack.payloads)),
                false,
            ),
            Err(e) => {
                rows.push_str(&format!(
                    "{k} {} -> not sent: {e}\n",
                    placed(&attack.payloads)
                ));
                // A recursive walk has no response to go on from.
                if walk.is_some() {
                    break;
                }
                continue;
            }
        };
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
        if expanded {
            crate::conversion_tags::mark_history(shared, &out.history);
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
        // The next recursive payload is extracted from this response; no
        // response ends the walk.
        if let (Some(w), Some((extract, _))) = (walk.as_mut(), &recursive) {
            let response = entry
                .as_ref()
                .and_then(|e| e.resp_raw.as_deref())
                .unwrap_or_default();
            w.feed(&crate::intruder_run::extract_all(extract, response));
        }
        history.extend(out.history);
        // Wait in short slices so a cancel is seen within one of them.
        let until = std::time::Instant::now() + delay;
        while k < needed && !ctx.cancel.load(Ordering::SeqCst) {
            let left = until.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                break;
            }
            pause.sleep(left.min(std::time::Duration::from_millis(50)));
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

/// The payloads of one request as the results table shows them: a Sniper
/// row keeps its `pos N payload "x"` form, the other types list every
/// position.
fn placed(payloads: &[Option<String>]) -> String {
    let shown = |p: &str| -> String { byte_text::shown(p).chars().take(PAYLOAD_SHOWN).collect() };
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
    fn the_block_shuffler_and_illegal_unicode_generators_are_bounded() {
        use serde_json::json;
        let made = |spec: serde_json::Value| generated_set(&spec).map_err(|e| e.0);
        // Two blocks, three boundaries; the extra string adds a third block.
        assert_eq!(
            made(json!({"type": "ecb_block_shuffler", "base": "AABB", "block_size": 2})).unwrap(),
            ["AAAABB", "BBAABB", "AAAABB", "AABBBB", "AABBAA", "AABBBB"]
        );
        assert_eq!(
            made(json!({"type": "ecb_block_shuffler", "base": "aabb", "hex": true, "block_size": 1, "extra": ["cc"]}))
                .unwrap()
                .len(),
            9
        );
        assert_eq!(
            made(json!({"type": "illegal_unicode", "items": ["a*b", "plain"], "max_encodings": 2}))
                .unwrap(),
            ["a%2fb", "a%c0%afb"]
        );
        assert_eq!(
            made(json!({"type": "illegal_unicode", "items": ["x.y"], "match_char": ".", "replace_char": ".", "max_bytes": 3, "max_encodings": 3, "percent_prefix": false, "lowercase": false})).unwrap(),
            ["x2Ey", "xC0AEy", "xE080AEy"]
        );
        // The count is the source's own: repeated blocks, items without
        // the match character and encodings that do not exist are not counted.
        assert_eq!(
            made(
                json!({"type": "ecb_block_shuffler", "base": "AAAAAAAAAAAAAAAA", "block_size": 2})
            )
            .unwrap()
            .len(),
            9
        );
        assert_eq!(
            made(json!({"type": "illegal_unicode", "items": ["a*b", "c*d", "plain"], "max_encodings": 64})).unwrap().len(),
            4
        );
        for refused in [
            json!({"type": "ecb_block_shuffler", "base": "AABB"}),
            json!({"type": "ecb_block_shuffler", "base": "AABB", "block_size": 0}),
            json!({"type": "ecb_block_shuffler", "base": "A", "block_size": 2}),
            json!({"type": "ecb_block_shuffler", "base": "A".repeat(1025), "block_size": 16}),
            json!({"type": "ecb_block_shuffler", "base": "ABCDEFGHIJKLMNOPQR", "block_size": 2}),
            json!({"type": "illegal_unicode", "items": ["a*b", "c*d"], "max_encodings": 33, "max_bytes": 3, "illegal_hex": true, "hex_permute": true}),
            json!({"type": "ecb_block_shuffler", "base": "AABB", "block_size": 2, "extra": "CC"}),
            json!({"type": "illegal_unicode", "items": ["a*b"]}),
            json!({"type": "illegal_unicode", "items": ["a*b"], "max_encodings": 65}),
            json!({"type": "illegal_unicode", "items": ["a*b"], "max_encodings": 2, "max_bytes": 7}),
            json!({"type": "illegal_unicode", "items": ["a*b"], "max_encodings": 2, "match_char": "**"}),
            json!({"type": "illegal_unicode", "items": ["a*b"], "max_encodings": 2, "replace_char": "é"}),
            json!({"type": "illegal_unicode", "items": ["plain"], "max_encodings": 2}),
        ] {
            assert!(made(refused.clone()).is_err(), "{refused}");
        }
    }

    #[test]
    fn the_dates_generator_steps_by_calendar_units_and_refuses_long_runs() {
        use serde_json::json;
        let dates = |spec: serde_json::Value| generated_set(&spec).map_err(|e| e.0);
        assert_eq!(
            dates(json!({"type": "dates", "from": "2026-01-30", "to": "2026-02-02"})).unwrap(),
            ["2026-01-30", "2026-01-31", "2026-02-01", "2026-02-02"]
        );
        // Months keep the day where the month allows it, as Burp does.
        assert_eq!(
            dates(json!({"type": "dates", "from": "2026-01-31", "to": "2026-04-30", "unit": "months", "format": "dd/MM/yyyy"})).unwrap(),
            ["31/01/2026", "28/02/2026", "28/03/2026", "28/04/2026"]
        );
        assert_eq!(
            dates(json!({"type": "dates", "from": "2026-01-01", "to": "2026-03-01", "unit": "weeks", "step": 4, "preset": 5})).unwrap(),
            ["01/2026", "01/2026", "02/2026"]
        );
        // The last week the calendar holds runs into a year it does not.
        assert_eq!(
            dates(json!({"type": "dates", "from": "9999-12-31", "to": "9999-12-31", "format": "YYYY-'W'w yyyy"})).unwrap(),
            ["10000-W1 9999"]
        );
        for refused in [
            json!({"type": "dates", "from": "2026-01-01"}),
            json!({"type": "dates", "from": "yesterday", "to": "2026-01-02"}),
            json!({"type": "dates", "from": "2026-01-02", "to": "2026-01-01"}),
            json!({"type": "dates", "from": "2026-01-01", "to": "2026-01-02", "step": 0}),
            json!({"type": "dates", "from": "2026-01-01", "to": "2026-01-02", "unit": "hours"}),
            json!({"type": "dates", "from": "2026-01-01", "to": "2026-01-02", "unit": 5}),
            json!({"type": "dates", "from": "2026-01-01", "to": "2026-01-02", "preset": 6}),
            json!({"type": "dates", "from": "2026-01-01", "to": "2026-01-02", "format": ""}),
            json!({"type": "dates", "from": "0001-01-01", "to": "9999-12-31"}),
            json!({"type": "dates", "from": "2026-01-01", "to": "2026-01-02", "format": "'unclosed"}),
        ] {
            assert!(dates(refused.clone()).is_err(), "{refused}");
        }
    }

    #[test]
    fn the_predefined_list_generator_takes_a_window_and_refuses_to_cut() {
        use serde_json::json;
        let set = generated_set(&json!({"type": "predefined_list", "name": "a-z"})).unwrap();
        assert_eq!(set.len(), 26);
        let window = generated_set(
            &json!({"type": "predefined_list", "name": "0-9", "start": 8, "count": 5}),
        )
        .unwrap();
        assert_eq!(window, ["8", "9"]);
        let whole = generated_set(&json!({"type": "predefined_list", "name": "Passwords"}));
        assert!(whole.unwrap_err().0.contains("pass start"));
        let first =
            generated_set(&json!({"type": "predefined_list", "name": "Passwords", "count": 64}))
                .unwrap();
        assert_eq!(first.len(), INTRUDER_MAX_PAYLOADS);
        for bad in [
            json!({"type": "predefined_list", "name": "../Passwords"}),
            json!({"type": "predefined_list"}),
            json!({"type": "predefined_list", "name": "a-z", "start": 26}),
        ] {
            assert!(generated_set(&bad).is_err(), "{bad}");
        }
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
        // Sizes are refused from the arguments, before a source is built:
        // each of these would loop or allocate without end otherwise.
        for spec in [
            json!({"type": "brute_forcer", "charset": "ab", "min_len": 1, "max_len": u64::MAX}),
            json!({"type": "brute_forcer", "charset": "a", "min_len": 2_000_000_000u64, "max_len": 2_000_000_000u64}),
            json!({"type": "brute_forcer", "charset": "ab", "min_len": 4_294_967_296u64, "max_len": 4_294_967_296u64}),
            json!({"type": "brute_forcer", "charset": "ab", "min_len": 0, "max_len": 0}),
            json!({"type": "character_blocks", "base": "A", "min_len": 4_000_000_000u64, "max_len": 4_000_000_000u64}),
            json!({"type": "character_blocks", "base": "A", "min_len": 0, "max_len": 1_000_000_000_000u64}),
            json!({"type": "numbers", "from": 1, "to": 1, "min_digits": 10_000_000_000u64}),
            json!({"type": "numbers", "from": 1, "to": 999_999_999}),
            json!({"type": "numbers", "from": "abc", "to": 5}),
            json!({"type": "numbers", "from": 0, "to": 1, "step": 0.1}),
            json!({"type": "numbers", "from": 1, "to": 5, "step": 0}),
            json!({"type": "null", "count": u64::MAX}),
            json!({"type": "list", "items": ["a", 1]}),
        ] {
            assert!(generated_set(&spec).is_err(), "{spec}");
        }
        assert_eq!(
            generated_set(&json!({"type": "numbers", "from": 3, "to": 1, "step": -1})).unwrap(),
            ["3", "2", "1"]
        );
        assert!(generated_set(&json!({"type": "numbers", "from": 1})).is_err());
        // The generators that vary each item.
        assert_eq!(
            generated_set(
                &json!({"type": "case_modification", "items": ["aB"], "lower": true, "upper": true})
            )
            .unwrap(),
            ["AB", "ab"]
        );
        assert_eq!(
            generated_set(&json!({"type": "custom_iterator", "lists": [["a", "b"], ["1", "2"]], "separators": ["-"]})).unwrap(),
            ["a-1", "b-1", "a-2", "b-2"]
        );
        assert_eq!(
            generated_set(&json!({"type": "character_substitution", "items": ["ab"]})).unwrap(),
            ["ab", "4b", "a8", "48"]
        );
        assert_eq!(
            generated_set(
                &json!({"type": "character_substitution", "items": ["ab"], "rules": {"a": "@"}})
            )
            .unwrap(),
            ["ab", "@b"]
        );
        assert_eq!(
            generated_set(
                &json!({"type": "username_generator", "items": ["Peter Wiener"], "max_per_item": 3})
            )
            .unwrap(),
            ["PeterWiener", "Peter.Wiener", "WienerPeter"]
        );
        // Case-sensitive substitution counts only the exact character.
        assert_eq!(
            generated_set(&json!({"type": "character_substitution", "items": ["AAAAAAA"], "rules": {"a": "4"}, "case_sensitive": true})).unwrap(),
            ["AAAAAAA"]
        );
        assert_eq!(
            generated_set(&json!({"type": "character_frobber", "base": "ab"}))
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            generated_set(&json!({"type": "bit_flipper", "base": "A"}))
                .unwrap()
                .len(),
            8
        );
        for spec in [
            json!({"type": "custom_iterator", "lists": [["a", "b", "c", "d", "e", "f", "g", "h", "i"], ["1", "2", "3", "4", "5", "6", "7", "8"]]}),
            json!({"type": "character_substitution", "items": ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]}),
            json!({"type": "character_substitution", "items": ["ab"], "rules": {"ab": "c"}}),
            json!({"type": "case_modification", "items": ["a".repeat(65)]}),
            json!({"type": "username_generator", "items": ["a b"], "max_per_item": 65}),
            json!({"type": "bit_flipper", "base": "a".repeat(9)}),
            json!({"type": "case_modification", "items": []}),
        ] {
            assert!(generated_set(&spec).is_err(), "{spec}");
        }
        // Processing rules run in order on a whole set.
        let rules = processing_rules(&[
            json!({"rule": "skip_if_matches", "regex": "^b"}),
            json!({"rule": "uppercase"}),
            json!({"rule": "prefix", "text": "id="}),
            json!({"rule": "base64_encode"}),
        ])
        .unwrap();
        let sets =
            processed_sets(vec![vec!["ab".into(), "ba".into(), "c".into()]], &rules).unwrap();
        assert_eq!(sets, [["aWQ9QUI=", "aWQ9Qw=="]]);
        let md5 = processing_rules(&[json!({"rule": "hash", "algorithm": "MD5"})]).unwrap();
        assert_eq!(
            processed_sets(vec![vec!["abc".into()]], &md5).unwrap(),
            [["900150983cd24fb0d6963f7d28e17f72"]]
        );
        // A bad regex, an emptied set, an oversized result and rules that
        // reach outside the payload are refused.
        let bad =
            processing_rules(&[json!({"rule": "match_replace", "regex": "(", "replacement": ""})])
                .unwrap();
        assert!(processed_sets(vec![vec!["a".into()]], &bad).is_err());
        let all = processing_rules(&[json!({"rule": "skip_if_matches", "regex": "."})]).unwrap();
        assert!(processed_sets(vec![vec!["a".into()]], &all).is_err());
        let grow = processing_rules(&[
            json!({"rule": "match_replace", "regex": "a", "replacement": "a".repeat(200)}),
        ])
        .unwrap();
        assert!(processed_sets(vec![vec!["a".repeat(600)]], &grow).is_err());
        assert!(processing_rules(&[json!({"rule": "hash", "algorithm": "sha256"})]).is_err());
        for rule in ["collaborator", "extension", "ReplaceCollaborator"] {
            assert!(processing_rules(&[json!({"rule": rule})]).is_err());
        }
        assert!(generated_set(&json!({"type": "list", "items": []})).is_err());
    }
}
