//! What the agent tools and `webprobe-headless viewstate` do with a call:
//! one implementation for both. A call is a JSON object (the tools' own
//! arguments) and, when it is about a message, the message's bytes. The
//! validation key a call gives is used and forgotten: it is never part of
//! an answer.

use serde_json::{Value, json};

use super::{
    Coding, Field, Found, MacAlg, MacKey, Reading, Seal, ViewState, ViewStateError, find,
    parse_path, read, replace, rows_json, scanner_reports,
};

/// Why a call could not be answered. Never carries key material.
#[derive(Debug, thiserror::Error)]
pub enum CommandError {
    #[error("{0}")]
    Args(String),
    #[error("{0}")]
    State(#[from] ViewStateError),
}

fn bad(text: impl Into<String>) -> CommandError {
    CommandError::Args(text.into())
}

fn arg<'a>(args: &'a Value, name: &str) -> Option<&'a str> {
    args.get(name)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

/// What a call is about: the message if there is one, what it holds, and
/// the field chosen.
struct Source {
    message: Option<Vec<u8>>,
    found: Found,
    field: Field,
}

fn source(args: &Value, message: Option<Vec<u8>>) -> Result<Source, CommandError> {
    if let Some(value) = arg(args, "value") {
        let field = Field {
            name: arg(args, "field").unwrap_or("__VIEWSTATE").to_string(),
            place: "given",
            span: None,
            coding: Coding::Plain,
            value: value.to_string(),
        };
        return Ok(Source {
            message: None,
            found: Found::default(),
            field,
        });
    }
    let message = message.ok_or_else(|| bad("give value, message or history_id"))?;
    let found = find(&message);
    let wanted = arg(args, "field");
    let field = found
        .fields
        .iter()
        .find(|f| wanted.is_none_or(|w| f.name.eq_ignore_ascii_case(w)))
        .cloned()
        .ok_or_else(|| match wanted {
            Some(w) => bad(format!("the message has no field {w}")),
            None => bad("the message has no __VIEWSTATE or __EVENTVALIDATION field"),
        })?;
    Ok(Source {
        message: Some(message),
        found,
        field,
    })
}

/// The key a call gives, if it gives one. Without an algorithm, the one
/// whose MAC has the length of the bytes after the data.
fn key(args: &Value, src: &Source, state: &ViewState) -> Result<Option<MacKey>, CommandError> {
    let Some(key) = arg(args, "validation_key") else {
        return Ok(None);
    };
    let alg = match arg(args, "algorithm") {
        Some(name) => MacAlg::by_name(name)
            .ok_or_else(|| bad("algorithm is SHA1, HMACSHA256, HMACSHA384, HMACSHA512 or MD5"))?,
        None => MacAlg::by_len(state.trailer.len()).unwrap_or(MacAlg::Sha1),
    };
    let generator = arg(args, "generator")
        .or(src.found.generator.as_deref())
        .unwrap_or("");
    Ok(Some(MacKey::from_hex(
        alg,
        key,
        generator,
        arg(args, "user_key").unwrap_or(""),
    )?))
}

fn describe(src: &Source, reading: &Reading) -> Value {
    let mut row = json!({
        "field": src.field.name,
        "where": src.field.place,
        "protection": reading.sentence(src.found.says_encrypted),
    });
    if let Some(g) = &src.found.generator {
        row["generator"] = g.clone().into();
    }
    if let Some(n) = &src.found.split {
        row["note"] = format!(
            "__VIEWSTATEFIELDCOUNT is {n}: the state is split over several fields and this is only the first piece"
        )
        .into();
    }
    if let Reading::State(s) = reading {
        row["format"] = s.format.label().into();
        row["mac_bytes"] = s.trailer.len().into();
        let (values, cut) = rows_json(&s.tree);
        row["values"] = values;
        if cut {
            row["values_cut"] = format!(
                "only the first {} of {} values are listed",
                super::JSON_ROWS_MAX,
                s.tree.len()
            )
            .into();
        }
        row["scanner_reports_no_mac"] = scanner_reports(src.field.value.trim()).into();
    }
    row
}

fn state<'a>(reading: &'a Reading, src: &Source) -> Result<&'a ViewState, CommandError> {
    reading
        .state()
        .ok_or_else(|| bad(reading.sentence(src.found.says_encrypted)))
}

/// Read the field a call names: what it is, how it is protected, its
/// values, and whether the MAC verifies when a key is given.
pub fn decode(args: &Value, message: Option<Vec<u8>>) -> Result<Value, CommandError> {
    let src = source(args, message)?;
    let reading = read(&src.field.value);
    let mut row = describe(&src, &reading);
    if let Reading::State(s) = &reading
        && let Some(key) = key(args, &src, s)?
    {
        if s.trailer.is_empty() {
            row["mac_not_checked"] = "there is no MAC to check".into();
        } else {
            row["mac_verified"] = s.verify(&key).into();
        }
    }
    if src.message.is_some() {
        let others: Vec<String> = src
            .found
            .fields
            .iter()
            .filter(|f| **f != src.field)
            .map(Field::label)
            .collect();
        if !others.is_empty() {
            row["other_fields"] = others.into();
        }
    }
    Ok(row)
}

/// Apply a call's edits and write the value back.
pub fn edit(args: &Value, message: Option<Vec<u8>>) -> Result<Value, CommandError> {
    let src = source(args, message)?;
    let reading = read(&src.field.value);
    let mut state = state(&reading, &src)?.clone();
    let edits = args["edits"]
        .as_array()
        .filter(|e| !e.is_empty())
        .ok_or_else(|| bad("edits is a list of {path, value, kind}"))?;
    for e in edits {
        let path = parse_path(
            e["path"]
                .as_str()
                .ok_or_else(|| bad("an edit needs path"))?,
        )?;
        let kind = e["kind"].as_str().filter(|k| !k.is_empty());
        let value = e["value"].as_str().unwrap_or("");
        state.tree.set_at(&path, kind, value)?;
    }
    let key = key(args, &src, &state)?;
    let seal = match (arg(args, "mac"), key) {
        (Some("keep"), _) | (None, None) => Seal::Keep,
        (Some("remove" | "none"), _) => Seal::Remove,
        (Some("sign") | None, Some(key)) => Seal::Sign(key),
        (Some("sign"), None) => return Err(bad("mac sign needs validation_key")),
        _ => return Err(bad("mac is keep, remove or sign")),
    };
    let value = state.value(&seal)?;
    let mut row = json!({
        "field": src.field.name,
        "changed": value != src.field.value.trim(),
        "mac": match &seal {
            Seal::Keep if state.trailer.is_empty() => "none: the value had none",
            Seal::Keep => "kept as it was: the server refuses the value unless it does not check the MAC",
            Seal::Remove => "removed",
            Seal::Sign(_) => "signed with the key given",
        },
        "value": value,
    });
    if let Some(message) = &src.message {
        match replace(message, &src.field, &value) {
            Some(new) => row["message"] = String::from_utf8_lossy(&new).into_owned().into(),
            None => {
                row["message_not_written"] =
                    "the field sits in a compressed or chunked body: put the value in yourself"
                        .into();
            }
        }
    }
    Ok(row)
}

/// [`decode`] as text for a terminal: what the field is, then the tree,
/// one value a line with its path.
pub fn decode_text(args: &Value, message: Option<Vec<u8>>) -> Result<String, CommandError> {
    let src = source(args, message.clone())?;
    let answer = decode(args, message)?;
    let mut out = format!("{} ({})\n", src.field.name, src.field.place);
    let line = |name: &str| answer[name].as_str().map(|v| format!("{v}\n"));
    out.extend(line("format"));
    out.extend(line("protection"));
    if let Some(g) = answer["generator"].as_str() {
        out.push_str(&format!("Generator: {g}\n"));
    }
    match answer["mac_verified"].as_bool() {
        Some(true) => out.push_str("The MAC verifies with the key given.\n"),
        Some(false) => out.push_str("The MAC does not verify with the key given.\n"),
        None => {}
    }
    out.extend(line("mac_not_checked"));
    out.extend(line("note"));
    if let Reading::State(s) = read(&src.field.value) {
        out.push('\n');
        out.push_str(&super::outline(&s.tree));
    }
    Ok(out)
}
