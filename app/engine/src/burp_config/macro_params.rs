//! A macro item's `custom_parameters` in Burp's file
//! (qa/burp-captures-2026-12-24/macro-custom-params).

use crate::macros::{Capture, End, Place, Start};
use serde_json::{Value, json};

/// Why an entry is not read.
#[derive(Debug, thiserror::Error)]
pub(super) enum Unreadable {
    #[error("its `{0}` {1:?} is not known")]
    Word(&'static str, String),
    #[error("its `{0}` is not a number")]
    Number(&'static str),
    #[error("the expression {0:?} is not valid here")]
    Expression(String),
}

/// One entry read.
pub(super) fn capture_from(entry: &Value) -> Result<Capture, Unreadable> {
    let text = |key: &str| entry.get(key).and_then(Value::as_str).unwrap_or_default();
    let flag = |key: &str, default| entry.get(key).and_then(Value::as_bool).unwrap_or(default);
    let number = |key: &'static str| {
        let n = entry.get(key).and_then(Value::as_u64);
        n.and_then(|n| usize::try_from(n).ok())
            .ok_or(Unreadable::Number(key))
    };
    let unknown = |key: &'static str| Err(Unreadable::Word(key, text(key).into()));
    let place = match text("extract_mode") {
        "regex" => {
            let expression = text("regular_expression");
            let expression = match flag("case_sensitive", true) {
                true => expression.to_string(),
                false => format!("(?i){expression}"),
            };
            if regex::Regex::new(&expression).is_err() {
                return Err(Unreadable::Expression(expression));
            }
            Place::Expression(expression)
        }
        "define_start_and_end" => Place::Between(
            match text("start_at_mode") {
                "after_expression" => Start::After(text("start_after_expression").into()),
                "at_offset" => Start::Offset(number("start_af_offset")?),
                _ => return unknown("start_at_mode"),
            },
            match text("end_mode") {
                "at_delimiter" => End::Before(text("end_at_delimiter").into()),
                "fixed_length" => End::Length(number("end_at_fixed_length")?),
                _ => return unknown("end_mode"),
            },
        ),
        _ => return unknown("extract_mode"),
    };
    Ok(Capture {
        name: text("name").into(),
        place,
        body_only: flag("exclude_http_headers", false),
        url_encoded: flag("url_encoded", false),
    })
}

/// One entry written. What the chosen modes do not use has the values Burp
/// writes for a setting that was never touched.
pub(super) fn capture_json(capture: &Capture) -> Value {
    let mut entry = json!({
        "end_at_delimiter": "",
        "end_at_fixed_length": -1,
        "end_mode": "at_delimiter",
        "exclude_http_headers": capture.body_only,
        "extract_mode": "define_start_and_end",
        "name": capture.name,
        "start_af_offset": -1,
        "start_after_expression": "",
        "start_at_mode": "after_expression",
        "url_encoded": capture.url_encoded,
    });
    match &capture.place {
        Place::Expression(expression) => {
            let bare = expression.strip_prefix("(?i)");
            let expression = bare.unwrap_or(expression);
            // Burp takes the first group and refuses an expression without.
            let grouped = regex::Regex::new(expression).is_ok_and(|e| e.captures_len() > 1);
            entry["extract_mode"] = json!("regex");
            entry["case_sensitive"] = json!(bare.is_none());
            entry["regular_expression"] = match grouped {
                true => json!(expression),
                false => json!(format!("({expression})")),
            };
        }
        Place::Between(start, end) => {
            match start {
                Start::After(text) => entry["start_after_expression"] = json!(text),
                Start::Offset(at) => {
                    entry["start_at_mode"] = json!("at_offset");
                    entry["start_af_offset"] = json!(at);
                }
            }
            match end {
                End::Before(text) => entry["end_at_delimiter"] = json!(text),
                End::Length(len) => {
                    entry["end_mode"] = json!("fixed_length");
                    entry["end_at_fixed_length"] = json!(len);
                }
            }
        }
    }
    entry
}
