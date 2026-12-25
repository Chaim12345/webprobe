//! The ViewState tools: read ASP.NET `__VIEWSTATE` and `__EVENTVALIDATION`
//! as a tree, and change values in it. They send nothing. The validation
//! key a call gives is used and forgotten: it is never part of an answer.

use serde_json::{Value, json};

use crate::viewstate::command::{self, CommandError};

use super::model::{ToolCall, ToolSpec};
use super::tools::{ToolCtx, ToolOutcome};

fn text(description: &str) -> Value {
    json!({"type": "string", "description": description})
}

fn schema(extra: Value, required: &[&str]) -> Value {
    let mut properties = json!({
        "value": text("the field's value itself, Base64 (give this, message or history_id)"),
        "message": text("a raw HTTP request or response holding the field"),
        "history_id": {"type": "integer", "description": "a history item holding the field"},
        "part": text("with history_id: request (default) or response"),
        "field": text("which field when the message has several: __VIEWSTATE (default) or __EVENTVALIDATION"),
        "validation_key": text("machineKey validationKey as hex, to check or make the MAC"),
        "algorithm": text("SHA1, HMACSHA256, HMACSHA384, HMACSHA512 or MD5 (default: by the MAC's length)"),
        "generator": text("the page's __VIEWSTATEGENERATOR as hex (default: the message's own)"),
        "user_key": text("the page's ViewStateUserKey, if it sets one"),
    });
    if let (Some(all), Some(more)) = (properties.as_object_mut(), extra.as_object()) {
        all.extend(more.clone());
    }
    json!({"type": "object", "properties": properties, "required": required})
}

pub fn specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec::new(
            "viewstate_decode",
            "Read ASP.NET ViewState (__VIEWSTATE, __EVENTVALIDATION) as a tree of values, each with a path, and say whether it is protected by a MAC or encrypted. With a validation key, also say whether the MAC verifies. Sends nothing.",
            schema(json!({}), &[]),
        )
        .reads(),
        ToolSpec::new(
            "viewstate_edit",
            "Change values of ASP.NET ViewState and write it back as Base64, with a new MAC when a validation key is given. With a message, also returns it with the new value in the old one's place. Sends nothing: send the result with send_one.",
            schema(
                json!({
                    "edits": {
                        "type": "array",
                        "description": "the changes, applied in order",
                        "items": {
                            "type": "object",
                            "properties": {
                                "path": text("the value's path from viewstate_decode, such as 0.2.1"),
                                "value": text("its new text"),
                                "kind": text("give the value a new kind: null, string, int, bool, int16, byte, char, double, single, datetime or binary (default: the kind it has)"),
                            },
                            "required": ["path"],
                        },
                    },
                    "mac": text("keep the bytes after the data (default without a key), remove them, or sign (default with a key)"),
                }),
                &["edits"],
            ),
        )
        .reads(),
    ]
}

fn bad(text: impl Into<String>) -> CommandError {
    CommandError::Args(text.into())
}

fn arg<'a>(args: &'a Value, name: &str) -> Option<&'a str> {
    args.get(name)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

/// The message a call names, when it names one.
fn message(ctx: &ToolCtx<'_>, args: &Value) -> Result<Option<Vec<u8>>, CommandError> {
    if let Some(m) = arg(args, "message") {
        return Ok(Some(m.as_bytes().to_vec()));
    }
    let Some(id) = args.get("history_id").and_then(Value::as_u64) else {
        return Ok(None);
    };
    let entry = ctx
        .shared
        .history
        .get(id)
        .ok_or_else(|| bad(format!("history id {id} does not exist")))?;
    if ctx.scope.has_includes()
        && !ctx
            .scope
            .in_scope_exchange(entry.https, &entry.host, entry.port, &entry.path)
    {
        return Err(bad(format!("history id {id} is out of scope")));
    }
    Ok(Some(match arg(args, "part") {
        Some("response") => entry
            .resp_raw
            .as_deref()
            .ok_or_else(|| bad(format!("history id {id} has no response")))?
            .to_vec(),
        _ => entry.req_raw.to_vec(),
    }))
}

/// Handle one of [`specs`]' tools; `None` means another module owns the name.
pub fn execute(ctx: &mut ToolCtx<'_>, call: &ToolCall) -> Option<ToolOutcome> {
    let run = match call.name.as_str() {
        "viewstate_decode" => command::decode,
        "viewstate_edit" => command::edit,
        _ => return None,
    };
    let result = message(ctx, &call.args).and_then(|m| run(&call.args, m));
    Some(match result {
        Ok(v) => ToolOutcome::ok(v.to_string()),
        Err(e) => ToolOutcome::err(e.to_string()),
    })
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::sync::Arc;

    use super::*;
    use crate::net::Shared;

    const KEY: &str = "000102030405060708090A0B0C0D0E0F10111213";
    const SIGNED: &str = "/wEPDwUKLTEyMzQ1Njc4OWRk6MET6Hb2Tpd8/YnbmoocPOHSYUA=";
    /// The same state with "role=admin" in it, signed by Python's hmac.
    const ADMIN: &str = "/wEPDwUKcm9sZT1hZG1pbmRkx5a2rteu9tsW6QMUkiyJBbcXF0Q=";

    fn call(shared: &Arc<Shared>, origins: &[String], name: &str, args: Value) -> (bool, Value) {
        let out = super::super::catalog::call(shared, 1, "test", "goal", origins, name, args);
        let content = out["content"].as_str().unwrap_or_default().to_string();
        (
            out["ok"] == true,
            serde_json::from_str(&content).unwrap_or(Value::String(content)),
        )
    }

    #[test]
    fn a_value_is_decoded_checked_edited_and_signed() {
        let shared = Shared::in_memory();
        let (ok, out) = call(&shared, &[], "viewstate_decode", json!({"value": SIGNED}));
        assert!(ok, "{out}");
        assert_eq!(out["mac_bytes"], 20);
        assert!(
            out["protection"]
                .as_str()
                .unwrap()
                .starts_with("Protected by a MAC of 20 bytes (SHA1)")
        );
        assert_eq!(out["scanner_reports_no_mac"], false);
        assert_eq!(
            out["values"][2],
            json!({"path": "0.0", "kind": "String", "name": "first", "value": "-123456789"})
        );
        assert!(out.get("mac_verified").is_none());

        let with_key = json!({"value": SIGNED, "validation_key": KEY, "generator": "CA0B0334"});
        let (_, out) = call(&shared, &[], "viewstate_decode", with_key);
        assert_eq!(out["mac_verified"], true);
        let wrong = json!({"value": SIGNED, "validation_key": "00ff", "generator": "CA0B0334"});
        let (_, out) = call(&shared, &[], "viewstate_decode", wrong);
        assert_eq!(out["mac_verified"], false);
        assert!(
            !out.to_string().contains("00ff"),
            "the key is not in the answer"
        );

        let edit = json!({
            "value": SIGNED, "validation_key": KEY, "generator": "CA0B0334",
            "edits": [{"path": "0.0", "value": "role=admin"}],
        });
        let (ok, out) = call(&shared, &[], "viewstate_edit", edit);
        assert!(ok, "{out}");
        assert_eq!(out["value"], ADMIN);
        assert_eq!(out["changed"], true);
        assert_eq!(out["mac"], "signed with the key given");
        assert!(!out.to_string().to_ascii_uppercase().contains(KEY));

        // Without a key the old MAC stays, and the answer says what that means.
        let edit =
            json!({"value": SIGNED, "edits": [{"path": "0.1", "kind": "bool", "value": "true"}]});
        let (_, out) = call(&shared, &[], "viewstate_edit", edit);
        assert!(out["mac"].as_str().unwrap().starts_with("kept as it was"));
        let edit = json!({"value": SIGNED, "mac": "remove", "edits": [{"path": "0.0", "value": "role=admin"}]});
        let (_, out) = call(&shared, &[], "viewstate_edit", edit);
        assert_eq!(out["value"], "/wEPDwUKcm9sZT1hZG1pbmRk");
    }

    #[test]
    fn what_cannot_be_done_is_an_error_that_says_why() {
        let shared = Shared::in_memory();
        for (name, args, want) in [
            (
                "viewstate_decode",
                json!({}),
                "give value, message or history_id",
            ),
            (
                "viewstate_decode",
                json!({"history_id": 99}),
                "history id 99 does not exist",
            ),
            (
                "viewstate_decode",
                json!({"message": "GET / HTTP/1.1\r\n\r\n"}),
                "the message has no __VIEWSTATE or __EVENTVALIDATION field",
            ),
            (
                "viewstate_edit",
                json!({"value": "jBHwM5pAB10=", "edits": [{"path": "0", "value": "x"}]}),
                "Probably encrypted",
            ),
            (
                "viewstate_edit",
                json!({"value": SIGNED, "edits": []}),
                "edits is a list",
            ),
            (
                "viewstate_edit",
                json!({"value": SIGNED, "edits": [{"path": "7", "value": "x"}]}),
                "there is no value at path '7'",
            ),
            (
                "viewstate_edit",
                json!({"value": SIGNED, "mac": "sign", "edits": [{"path": "0.0", "value": "x"}]}),
                "mac sign needs validation_key",
            ),
            (
                "viewstate_edit",
                json!({"value": SIGNED, "validation_key": "zz", "edits": [{"path": "0.0", "value": "x"}]}),
                "the validation key is hex text",
            ),
        ] {
            let (ok, out) = call(&shared, &[], name, args);
            assert!(!ok, "{name}: {out}");
            assert!(
                out.as_str().unwrap_or_default().contains(want),
                "{name}: {out}"
            );
        }
        // An opaque value is described, not refused, by decode.
        let (ok, out) = call(
            &shared,
            &[],
            "viewstate_decode",
            json!({"value": "jBHwM5pAB10="}),
        );
        assert!(ok);
        assert!(
            out["protection"]
                .as_str()
                .unwrap()
                .starts_with("Probably encrypted")
        );
        assert!(out.get("values").is_none());
    }

    /// A page as an ASP.NET application with a machine key would serve and
    /// accept it: it gives out signed state, and takes a post back only
    /// when its MAC is right. It knows nothing of this crate's writer: the
    /// two values it accepts were signed by Python's hmac.
    fn serve_page() -> (String, std::thread::JoinHandle<Vec<String>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let mut seen = Vec::new();
            for _ in 0..3 {
                let (mut s, _) = listener.accept().unwrap();
                let mut buf = vec![0; 8192];
                let mut request = Vec::new();
                loop {
                    let n = s.read(&mut buf).unwrap();
                    request.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&request).into_owned();
                    let Some((head, body)) = text.split_once("\r\n\r\n") else {
                        continue;
                    };
                    let length = head
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|v| v.trim().parse::<usize>().unwrap())
                        })
                        .unwrap_or(0);
                    if n == 0 || body.len() >= length {
                        break;
                    }
                }
                let request = String::from_utf8_lossy(&request).into_owned();
                let posted = request
                    .split("__VIEWSTATE=")
                    .nth(1)
                    .map(|v| v.split('&').next().unwrap_or("").to_string());
                let body = match posted.as_deref() {
                    None => format!(
                        "<form method=\"post\"><input type=\"hidden\" name=\"__VIEWSTATE\" id=\"__VIEWSTATE\" value=\"{SIGNED}\" /><input type=\"hidden\" name=\"__VIEWSTATEGENERATOR\" value=\"CA0B0334\" /></form>"
                    ),
                    Some("%2FwEPDwUKLTEyMzQ1Njc4OWRk6MET6Hb2Tpd8%2FYnbmoocPOHSYUA%3D") => {
                        "hello -123456789".to_string()
                    }
                    Some("%2FwEPDwUKcm9sZT1hZG1pbmRkx5a2rteu9tsW6QMUkiyJBbcXF0Q%3D") => {
                        "hello role=admin".to_string()
                    }
                    Some(_) => "Validation of viewstate MAC failed".to_string(),
                };
                seen.push(body.clone());
                let status = if body.starts_with("Validation") {
                    "500 Error"
                } else {
                    "200 OK"
                };
                write!(
                    s,
                    "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
            seen
        });
        (format!("http://127.0.0.1:{port}"), handle)
    }

    #[test]
    fn a_page_s_state_is_changed_signed_and_accepted_by_its_server() {
        let (origin, server) = serve_page();
        let host = origin.trim_start_matches("http://").to_string();
        let shared = Shared::in_memory();
        let origins = vec![format!("{origin}/")];
        let port: u16 = host.rsplit(':').next().unwrap().parse().unwrap();
        let send = |request: &str| {
            let args =
                json!({"host": "127.0.0.1", "port": port, "https": false, "request": request});
            let (ok, sent) = call(&shared, &origins, "send_one", args);
            assert!(ok, "{sent}");
            sent
        };
        send(&format!(
            "GET /a.aspx HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
        ));
        let id = shared
            .history
            .last()
            .expect("the page is in the history")
            .id;

        // The page's own field, read from the history.
        let from_history = json!({"history_id": id, "part": "response", "validation_key": KEY});
        let (ok, out) = call(&shared, &origins, "viewstate_decode", from_history);
        assert!(ok, "{out}");
        assert_eq!(out["where"], "page");
        assert_eq!(out["generator"], "CA0B0334");
        assert_eq!(
            out["mac_verified"], true,
            "the generator came from the page"
        );

        // The post back a browser would make, changed and signed.
        let body = "__VIEWSTATE=%2FwEPDwUKLTEyMzQ1Njc4OWRk6MET6Hb2Tpd8%2FYnbmoocPOHSYUA%3D&__VIEWSTATEGENERATOR=CA0B0334";
        let post = format!(
            "POST /a.aspx HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let edits = json!([{"path": "0.0", "value": "role=admin"}]);
        let unsigned = json!({"message": post, "edits": edits});
        let (_, kept) = call(&shared, &origins, "viewstate_edit", unsigned);
        let signed = json!({"message": post, "edits": edits, "validation_key": KEY});
        let (ok, out) = call(&shared, &origins, "viewstate_edit", signed);
        assert!(ok, "{out}");
        let refused = send(kept["message"].as_str().unwrap());
        assert!(refused.to_string().contains("500"), "{refused}");
        let accepted = send(out["message"].as_str().unwrap());
        assert!(accepted.to_string().contains("200 OK"), "{accepted}");
        let seen = server.join().unwrap();
        assert_eq!(seen[1], "Validation of viewstate MAC failed");
        assert_eq!(seen[2], "hello role=admin");

        // A history item outside the scope is not read.
        let elsewhere = vec!["http://127.0.0.1:1".to_string()];
        let (ok, out) = call(
            &shared,
            &elsewhere,
            "viewstate_decode",
            json!({"history_id": id, "part": "response"}),
        );
        assert!(!ok);
        assert!(out.as_str().unwrap().contains("out of scope"), "{out}");
    }
}
