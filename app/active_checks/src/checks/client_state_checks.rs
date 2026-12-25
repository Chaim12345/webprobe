//! Privilege escalation via forged client-side state (WebProbe extra, run
//! only with "WebProbe extra checks" on).
//!
//! A cookie whose value is base64 JSON naming an authorization attribute
//! (`role`, `isAdmin`, `admin`, `group`, `level`, ...) is sent with that
//! attribute raised (a role of `ADMIN` in the value's own case, `true` for a
//! flag, `1` for a level of `0`), and again with a made-up value as a
//! control. Echoes of the values are taken out of the answers before they
//! are compared. Reported when the raised value is answered with a 2xx page
//! unlike both the original and the control, and the page does not read as
//! a refusal: the server believed what the client said about itself.
//! A signed value (`payload.signature`) does not decode, and is left alone.

use super::*;
use serde_json::Value;

pub const CLIENT_STATE_ISSUE: &str = "Privilege escalation via forged client-side state";

const ATTRS: &[&str] = &[
    "role",
    "roles",
    "isadmin",
    "is_admin",
    "admin",
    "group",
    "level",
    "access",
    "usertype",
    "user_type",
    "type",
    "privilege",
    "privileges",
    "permission",
];
const REFUSALS: &[&str] = &[
    "denied",
    "forbidden",
    "not allowed",
    "not permitted",
    "re-authenticate",
    "reauthenticate",
    "unauthori",
    "not available",
    "insufficient",
    "permission",
    "sign in again",
    "could not be read",
    "invalid",
];

/// The bytes a base64 cookie value holds, and how to encode them back.
pub fn b64_json(v: &str) -> Option<(Value, bool, bool)> {
    let v = util::url_decode(v);
    if v.len() < 8 || v.contains('.') {
        return None;
    }
    let url = v.contains('-') || v.contains('_');
    let padded = v.ends_with('=');
    let mut t = v.trim_end_matches('=').replace('-', "+").replace('_', "/");
    while !t.len().is_multiple_of(4) {
        t.push('=');
    }
    let bytes = util::b64_decode(&t).ok()?;
    let json: Value = serde_json::from_slice(&bytes).ok()?;
    json.is_object().then_some((json, url, padded))
}

pub fn b64_encode_like(v: &Value, url: bool, padded: bool) -> String {
    let mut s = util::b64_encode(serde_json::to_string(v).unwrap_or_default().as_bytes());
    if url {
        s = s.replace('+', "-").replace('/', "_");
    }
    if !padded {
        s = s.trim_end_matches('=').to_string();
    }
    s
}

/// The raised value and a made-up control for an attribute's value.
pub fn raised(v: &Value, tag: &str) -> Option<(Value, Value)> {
    match v {
        Value::Bool(false) => Some((Value::Bool(true), Value::String(format!("wp{tag}")))),
        Value::Number(n) if n.as_u64() == Some(0) => Some((Value::from(1), Value::from(7_654_321))),
        Value::String(s) if !s.is_empty() && !s.to_ascii_lowercase().contains("admin") => {
            let admin = if s.chars().all(|c| !c.is_lowercase()) {
                "ADMIN".to_string()
            } else if s.chars().next().is_some_and(char::is_uppercase) {
                "Admin".to_string()
            } else {
                "admin".to_string()
            };
            let made_up = if admin == "ADMIN" {
                format!("WP{}", tag.to_ascii_uppercase())
            } else {
                format!("wp{tag}")
            };
            Some((Value::String(admin), Value::String(made_up)))
        }
        _ => None,
    }
}

fn set_cookie_value(raw: &str, name: &str, value: &str) -> String {
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((raw, ""));
    let head: Vec<String> = head
        .split("\r\n")
        .map(|l| match l.split_once(':') {
            Some((k, v)) if k.trim().eq_ignore_ascii_case("cookie") => {
                let parts: Vec<String> = v
                    .split(';')
                    .map(|p| match p.split_once('=') {
                        Some((pk, _)) if pk.trim() == name => format!("{}={value}", pk.trim()),
                        _ => p.trim().to_string(),
                    })
                    .collect();
                format!("{k}: {}", parts.join("; "))
            }
            _ => l.to_string(),
        })
        .collect();
    format!("{}\r\n\r\n{body}", head.join("\r\n"))
}

/// The answer's status and body, with the given values taken out (as
/// written and lowercased).
fn page(resp: &[u8], values: &[String]) -> (String, String) {
    let p = util::parse_http(resp);
    let mut body = String::from_utf8_lossy(&resp[p.head_len.min(resp.len())..]).into_owned();
    for v in values.iter().filter(|v| v.len() > 1) {
        body = body
            .replace(v.as_str(), "")
            .replace(&v.to_ascii_lowercase(), "");
    }
    (p.status, body)
}

pub fn refusal(body: &str) -> bool {
    let b = body.to_ascii_lowercase();
    REFUSALS.iter().any(|w| b.contains(w))
}

pub struct ForgedClientState;

impl RequestCheck for ForgedClientState {
    fn id(&self) -> &'static str {
        "active.forged-client-state"
    }
    fn issue(&self) -> &'static str {
        CLIENT_STATE_ISSUE
    }
    fn scope(&self) -> Scope {
        Scope::Request
    }
    fn run(&self, cx: &ScanCtx) {
        if cx.stopped() || !cx.runs(self.issue()) || !cx.entry.method.eq_ignore_ascii_case("GET") {
            return;
        }
        let Some(base) = cx.baseline.resp.as_deref() else {
            return;
        };
        let head = cx.req.split("\r\n\r\n").next().unwrap_or("");
        let cookies: Vec<(String, String)> = head
            .split("\r\n")
            .filter_map(|l| l.split_once(':'))
            .filter(|(k, _)| k.trim().eq_ignore_ascii_case("cookie"))
            .flat_map(|(_, v)| {
                v.split(';')
                    .filter_map(|p| p.split_once('='))
                    .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
                    .collect::<Vec<_>>()
            })
            .collect();
        let tag = util::rnd_id(6).to_ascii_lowercase();
        for (name, value) in cookies {
            let Some((json, url, padded)) = b64_json(&value) else {
                continue;
            };
            let obj = json.as_object().cloned().unwrap_or_default();
            for (key, val) in &obj {
                if cx.stopped() {
                    return;
                }
                if !ATTRS.contains(&key.to_ascii_lowercase().as_str()) {
                    continue;
                }
                let Some((up, made_up)) = raised(val, &tag) else {
                    continue;
                };
                let with = |v: &Value| {
                    let mut j = json.clone();
                    j[key.as_str()] = v.clone();
                    set_cookie_value(&cx.req, &name, &b64_encode_like(&j, url, padded))
                };
                let text = |v: &Value| {
                    v.as_str()
                        .map(str::to_string)
                        .unwrap_or_else(|| v.to_string())
                };
                let values = vec![text(val), text(&up), text(&made_up)];
                let raised_req = with(&up);
                let Some(r_up) = cx.send(raised_req.as_bytes()) else {
                    continue;
                };
                let Some(r_ctl) = cx.send(with(&made_up).as_bytes()) else {
                    continue;
                };
                let (p_up, p_ctl, p_base) = (
                    page(&r_up, &values),
                    page(&r_ctl, &values),
                    page(base, &values),
                );
                if !p_up.0.starts_with('2') || p_up == p_base || p_up == p_ctl || refusal(&p_up.1) {
                    continue;
                }
                // Once more, so a page that changes by itself does not count.
                let Some(again) = cx.send(raised_req.as_bytes()) else {
                    continue;
                };
                if page(&again, &values) != p_up {
                    continue;
                }
                let mut i = mk(
                    "high",
                    CLIENT_STATE_ISSUE,
                    &cx.entry,
                    format!(
                        "The <b>{}</b> cookie holds base64 JSON that names its own <b>{}</b> (<b>{}</b>). With it changed to <b>{}</b>, nothing else touched and no signature to break, the application answered with a page unlike the original and unlike a made-up value's (<b>{}</b>): it took the client's word for its privileges.",
                        util::html_encode(&name),
                        util::html_encode(key),
                        util::html_encode(&values[0]),
                        util::html_encode(&values[1]),
                        util::html_encode(&values[2])
                    ),
                );
                i.confidence = "Firm".into();
                cx.report(vec![i.with_evidence(vec![ScanEvidence::new(
                    raised_req.as_bytes(),
                    Some(&r_up),
                )])]);
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_decode_and_raise() {
        let (j, url, padded) =
            b64_json("eyJ1c2VyIjoiYWRhIiwicm9sZSI6IlVTRVIiLCJ0aGVtZSI6ImxpZ2h0In0=").unwrap();
        assert_eq!(j["role"], "USER");
        assert!(!url && padded);
        let (up, ctl) = raised(&j["role"], "abc").unwrap();
        assert_eq!((up, ctl), (Value::from("ADMIN"), Value::from("WPABC")));
        assert_eq!(
            raised(&Value::Bool(false), "x").unwrap().0,
            Value::Bool(true)
        );
        assert!(b64_json("eyJ1c2VyIjoiYWRhIn0.c2lnbmF0dXJl").is_none());
        let (j2, url2, padded2) = b64_json("eyJuYW1lIjoiYWRhIiwiaXNBZG1pbiI6ZmFsc2V9").unwrap();
        assert!(!padded2);
        // Member order may change (the JSON is re-encoded); the value may not.
        let again = b64_encode_like(&j2, url2, padded2);
        assert!(!again.ends_with('='));
        assert_eq!(b64_json(&again).unwrap().0, j2);
        assert!(refusal(
            "Administrator access denied: administrator sessions must re-authenticate"
        ));
        assert!(!refusal("Welcome ada. Administration: 3 pending reports"));
    }
}
