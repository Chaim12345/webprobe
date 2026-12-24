//! The JWT tools: decode, sign, attack and list the project's keys. They
//! send nothing. Key material never appears in an answer: keys are named by
//! id and described by their public half.

use serde_json::{Value, json};
use webprobe_support::jose::{Key, parse_key};

use crate::jwt_editor::{self as editor, Attack, Found, Jwt, Signer};
use crate::jwt_keys::{self, JwtKey};

use super::model::{ToolCall, ToolSpec};
use super::tools::{ToolCtx, ToolOutcome};

/// Why a call could not be answered. Never carries key material.
#[derive(Debug, thiserror::Error)]
enum ToolError {
    #[error("{0}")]
    Args(String),
    #[error("{0}")]
    Token(#[from] editor::JwtError),
    #[error("{0}")]
    Keys(#[from] jwt_keys::JwtKeyError),
}

fn bad(text: impl Into<String>) -> ToolError {
    ToolError::Args(text.into())
}

fn schema(mut properties: Value, extra: Value, required: &[&str]) -> Value {
    if let (Some(all), Some(more)) = (properties.as_object_mut(), extra.as_object()) {
        all.extend(more.clone());
    }
    json!({"type": "object", "properties": properties, "required": required})
}

fn text(description: &str) -> Value {
    json!({"type": "string", "description": description})
}

/// Where the token comes from: the same arguments on every token tool.
fn source_props() -> Value {
    json!({
        "token": text("the token itself (give this, message or history_id)"),
        "message": text("a raw HTTP request or response holding the token"),
        "history_id": {"type": "integer", "description": "a history item holding the token"},
        "part": text("with history_id: request (default) or response"),
        "index": {"type": "integer", "description": "which token of the message, counting from 0 (default 0)"},
    })
}

/// Which key or secret to use.
fn key_props() -> Value {
    json!({
        "secret": text("HMAC secret"),
        "secret_base64": {"type": "boolean", "description": "the secret is base64"},
        "key_id": text("a project key's id or name (jwt_keys_list)"),
        "private_key": text("an RSA or EC private key as PEM or JWK, not stored"),
        "private_key_path": text("or a file holding it, on the machine running WebProbe"),
        "public_key": text("an RSA or EC public key as PEM, JWK or JWK set"),
    })
}

pub fn specs() -> Vec<ToolSpec> {
    let mut both = source_props();
    if let (Some(all), Some(more)) = (both.as_object_mut(), key_props().as_object()) {
        all.extend(more.clone());
    }
    vec![
        ToolSpec::new(
            "jwt_decode",
            "Find the JSON Web Tokens of a message and decode header and claims. With a secret, public key or project key, also say whether each signature verifies. Sends nothing.",
            schema(both.clone(), json!({}), &[]),
        ).reads(),
        ToolSpec::new(
            "jwt_sign",
            "Edit a JSON Web Token and sign it again, keeping the signature, using alg none, an HMAC secret or an RSA/EC key. With a message, also returns it with the new token in the old one's place. Sends nothing.",
            schema(
                both.clone(),
                json!({
                    "header": text("the new header as JSON text (default: unchanged)"),
                    "claims": text("the new claims as JSON text (default: unchanged)"),
                    "sign": text("keep, none, secret or key (default: secret or key when one is given, else keep)"),
                    "algorithm": text("HS256/384/512, RS or PS256/384/512, ES256/384 (default: the key's, or the token's)"),
                }),
                &[],
            ),
        ).reads(),
        ToolSpec::new(
            "jwt_attack",
            "Forge a token in one step (none, embedded_jwk, alg_confusion, kid, zero_signature) or try a word list as its HMAC secret (weak_secret). Sends nothing: send the result with send_one.",
            schema(
                both,
                json!({
                    "attack": text("none, embedded_jwk, alg_confusion, kid, zero_signature or weak_secret"),
                    "kid": text("kid: your own kid value, signed with secret"),
                    "wordlist_path": text("weak_secret: a file with one secret a line (default: the built-in list)"),
                    "words": {"type": "array", "items": {"type": "string"}, "description": "weak_secret: the secrets to try instead of a file"},
                }),
                &["attack"],
            ),
        ).reads(),
        ToolSpec::new(
            "jwt_keys_list",
            "The project's JWT keys: id, name, type and, for RSA and EC keys, the public key. Secrets and private keys are never returned.",
            json!({"type": "object", "properties": {}, "required": []}),
        ).reads(),
    ]
}

fn arg<'a>(args: &'a Value, name: &str) -> Option<&'a str> {
    args.get(name)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

/// The message a call names, when it names one.
fn message(ctx: &ToolCtx<'_>, args: &Value) -> Result<Option<Vec<u8>>, ToolError> {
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

/// The tokens a call is about, and the message they sit in if there is one.
fn tokens(ctx: &ToolCtx<'_>, args: &Value) -> Result<(Option<Vec<u8>>, Vec<Found>), ToolError> {
    if let Some(token) = arg(args, "token") {
        let jwt = Jwt::parse(token).ok_or_else(|| bad("token is not a signed JWT"))?;
        let found = Found {
            start: 0,
            end: jwt.raw.len(),
            location: editor::Location::Body(String::new()),
            jwt,
        };
        return Ok((None, vec![found]));
    }
    let message = message(ctx, args)?.ok_or_else(|| bad("give token, message or history_id"))?;
    let found = editor::find(&message);
    if found.is_empty() {
        return Err(bad("the message holds no JWT"));
    }
    Ok((Some(message), found))
}

fn chosen<'a>(found: &'a [Found], args: &Value) -> Result<&'a Found, ToolError> {
    let index = args.get("index").and_then(Value::as_u64).unwrap_or(0);
    usize::try_from(index)
        .ok()
        .and_then(|i| found.get(i))
        .ok_or_else(|| {
            bad(format!(
                "no token {index}: the message holds {}",
                found.len()
            ))
        })
}

/// What a call gives to sign or verify with.
enum Material {
    Nothing,
    Secret(Vec<u8>),
    Key(Key),
}

fn stored(ctx: &ToolCtx<'_>, id: &str) -> Result<JwtKey, ToolError> {
    jwt_keys::current(ctx.shared)
        .find(id)
        .cloned()
        .ok_or_else(|| bad(format!("no project key is named {id}")))
}

/// The key text a call carries inline or in a file.
fn key_text(args: &Value, name: &str) -> Result<Option<String>, ToolError> {
    if let Some(t) = arg(args, name) {
        return Ok(Some(t.to_string()));
    }
    let Some(path) = arg(args, &format!("{name}_path")) else {
        return Ok(None);
    };
    webprobe_support::util::read_text_file_capped(std::path::Path::new(path), 1 << 20)
        .map(Some)
        .map_err(|e| bad(format!("could not read {path}: {e}")))
}

fn material(ctx: &ToolCtx<'_>, args: &Value) -> Result<Material, ToolError> {
    if let Some(secret) = arg(args, "secret") {
        let base64 = args["secret_base64"].as_bool().unwrap_or(false);
        return Ok(Material::Secret(jwt_keys::secret_bytes(secret, base64)?));
    }
    if let Some(id) = arg(args, "key_id") {
        let key = stored(ctx, id)?;
        return Ok(match key.secret() {
            Some(secret) => Material::Secret(secret),
            None => Material::Key(key.asymmetric()?),
        });
    }
    let text = match key_text(args, "private_key")? {
        Some(t) => Some(t),
        None => key_text(args, "public_key")?,
    };
    Ok(match text {
        Some(t) => Material::Key(parse_key(&t).map_err(jwt_keys::JwtKeyError::from)?),
        None => Material::Nothing,
    })
}

fn decode(ctx: &ToolCtx<'_>, args: &Value) -> Result<Value, ToolError> {
    let (_, found) = tokens(ctx, args)?;
    let with = material(ctx, args)?;
    let rows: Vec<Value> = found
        .iter()
        .enumerate()
        .map(|(index, f)| {
            let t = &f.jwt;
            let claims = serde_json::from_slice::<Value>(&t.payload())
                .unwrap_or_else(|_| editor::claims_text(t).into());
            let mut row = json!({
                "index": index,
                "location": f.location.label(),
                "token": t.raw,
                "algorithm": t.alg(),
                "header": t.header,
                "claims": claims,
                "signature_bytes": t.signature().len(),
            });
            let verified = match &with {
                Material::Nothing => None,
                Material::Secret(s) => Some(editor::verify_secret(t, s)),
                Material::Key(k) => Some(editor::verify_key(t, k)),
            };
            match verified {
                Some(Ok(ok)) => row["signature_verified"] = ok.into(),
                Some(Err(e)) => row["signature_not_checked"] = e.to_string().into(),
                None => {}
            }
            row
        })
        .collect();
    Ok(json!({ "tokens": rows }))
}

/// The new header or claims a call gives, else the token's own. An object
/// equal to the old one keeps the old text, so its bytes do not change.
fn part(args: &Value, name: &str, old: String) -> String {
    match args.get(name) {
        Some(Value::String(s)) if !s.is_empty() => s.clone(),
        Some(v @ Value::Object(_)) => {
            if serde_json::from_str::<Value>(&old).is_ok_and(|o| &o == v) {
                old
            } else {
                v.to_string()
            }
        }
        _ => old,
    }
}

/// A forged or signed token as an answer row, with the rewritten message.
fn answer(mut row: Value, message: Option<&[u8]>, at: &Found, token: &str) -> Value {
    row["token"] = token.into();
    if let Some(message) = message {
        let out = editor::replace(message, at, token);
        row["message"] = String::from_utf8_lossy(&out).into_owned().into();
    }
    row
}

fn sign(ctx: &ToolCtx<'_>, args: &Value) -> Result<Value, ToolError> {
    let (message, found) = tokens(ctx, args)?;
    let at = chosen(&found, args)?;
    let t = &at.jwt;
    let header = part(args, "header", editor::header_text(t));
    let claims = part(args, "claims", editor::claims_text(t));
    let with = material(ctx, args)?;
    let how = arg(args, "sign").unwrap_or(match with {
        Material::Nothing => "keep",
        Material::Secret(_) => "secret",
        Material::Key(_) => "key",
    });
    let own = t.alg();
    let algorithm = arg(args, "algorithm");
    let token = match (how, &with) {
        ("keep", _) => editor::rebuild(t, &header, &claims, Signer::Keep)?,
        ("none", _) => editor::rebuild(t, &header, &claims, Signer::Unsigned)?,
        ("secret", Material::Secret(secret)) => {
            let alg = algorithm.unwrap_or(if own.starts_with("HS") { &own } else { "HS256" });
            editor::rebuild(t, &header, &claims, Signer::Secret { alg, secret })?
        }
        ("key", Material::Key(key)) => {
            let fits = key.algorithms();
            let alg = algorithm.unwrap_or(if fits.contains(&own.as_str()) {
                &own
            } else {
                fits[0]
            });
            editor::rebuild(t, &header, &claims, Signer::Key { alg, key })?
        }
        ("secret", _) => return Err(bad("sign secret needs secret or the key_id of a secret")),
        ("key", _) => return Err(bad("sign key needs key_id or private_key")),
        _ => return Err(bad("sign is keep, none, secret or key")),
    };
    let row = json!({"changed": token != t.raw, "location": at.location.label()});
    Ok(answer(row, message.as_deref(), at, &token))
}

fn weak_secret(t: &Jwt, args: &Value) -> Result<Value, ToolError> {
    let words: Vec<&str> = args["words"]
        .as_array()
        .map(|w| w.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let done = if words.is_empty() {
        editor::crack(
            t,
            arg(args, "wordlist_path").map(std::path::Path::new),
            &|| false,
        )?
    } else {
        if !t.alg().starts_with("HS") {
            return Err(editor::JwtError::NotHmac(t.alg()).into());
        }
        editor::Cracked {
            secret: webprobe_support::jwt::weak_secret(t, words.iter().copied()),
            words: words.len(),
        }
    };
    Ok(
        json!({"found": done.secret.is_some(), "secret": done.secret, "words_tried_from": done.words}),
    )
}

fn attack(ctx: &ToolCtx<'_>, args: &Value) -> Result<Value, ToolError> {
    let (message, found) = tokens(ctx, args)?;
    let at = chosen(&found, args)?;
    let t = &at.jwt;
    let name = arg(args, "attack").ok_or_else(|| bad("jwt_attack needs attack"))?;
    if name == "weak_secret" {
        return weak_secret(t, args);
    }
    let with = material(ctx, args)?;
    let key = match &with {
        Material::Key(k) => Some(k),
        _ => None,
    };
    let pem = key_text(args, "public_key")?;
    let forged = match name {
        "none" => editor::attack(t, Attack::NoneAlgorithm)?,
        "embedded_jwk" => editor::attack(t, Attack::EmbeddedJwk { key })?,
        "alg_confusion" => {
            let public = key.ok_or_else(|| {
                bad("alg_confusion needs the server's public_key, or the key_id of an RSA or EC key")
            })?;
            editor::attack(
                t,
                Attack::Confusion {
                    public,
                    pem: pem.as_deref(),
                },
            )?
        }
        "kid" => {
            let secret = match &with {
                Material::Secret(s) => s.as_slice(),
                _ => b"",
            };
            editor::attack(
                t,
                Attack::Kid {
                    kid: arg(args, "kid"),
                    secret,
                },
            )?
        }
        "zero_signature" => editor::attack(t, Attack::ZeroSignature)?,
        other => return Err(bad(format!("unknown attack {other}"))),
    };
    let rows: Vec<Value> = forged
        .iter()
        .map(|f| answer(json!({"label": f.label}), message.as_deref(), at, &f.token))
        .collect();
    Ok(json!({ "forged": rows }))
}

fn keys_list(ctx: &ToolCtx<'_>) -> Value {
    let keys: Vec<Value> = jwt_keys::current(ctx.shared)
        .keys
        .iter()
        .map(JwtKey::public_info)
        .collect();
    json!({ "keys": keys })
}

/// Handle one of [`specs`]' tools; `None` means another module owns the name.
pub fn execute(ctx: &mut ToolCtx<'_>, call: &ToolCall) -> Option<ToolOutcome> {
    let args = &call.args;
    let result = match call.name.as_str() {
        "jwt_decode" => decode(ctx, args),
        "jwt_sign" => sign(ctx, args),
        "jwt_attack" => attack(ctx, args),
        "jwt_keys_list" => Ok(keys_list(ctx)),
        _ => return None,
    };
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

    const ALICE: &str = concat!(
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
        ".",
        "eyJzdWIiOiJhbGljZSIsImFkbWluIjpmYWxzZX0",
        ".",
        "p5Mus55cZcSzfRV3lM0GbOiQTAx1egOxVPXF1CIlARY"
    );
    const ADMIN: &str = concat!(
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
        ".",
        "eyJzdWIiOiJhbGljZSIsImFkbWluIjp0cnVlfQ",
        ".",
        "Sr2PPbAHlEX9vnT3HoT4PN2kO0UEVUb8H7_P3otEBHQ"
    );

    fn call(shared: &Arc<Shared>, origins: &[String], name: &str, args: Value) -> (bool, Value) {
        let out = super::super::catalog::call(shared, 1, "test", "goal", origins, name, args);
        let content = out["content"].as_str().unwrap_or_default().to_string();
        (
            out["ok"] == true,
            serde_json::from_str(&content).unwrap_or(Value::String(content)),
        )
    }

    /// A server that lets an admin in only with a token signed with "secret".
    fn admin_server() -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        webprobe_support::util::spawn_named("jwt-lab", move || {
            let Ok((mut socket, _)) = listener.accept() else {
                return;
            };
            let mut request = Vec::new();
            let mut buf = [0u8; 4096];
            while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                match socket.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => request.extend_from_slice(&buf[..n]),
                }
            }
            let admin = editor::find(&request).iter().any(|f| {
                editor::verify_secret(&f.jwt, b"secret").unwrap_or(false)
                    && f.jwt.claims().is_some_and(|c| c["admin"] == true)
            });
            let status = if admin { "200 OK" } else { "403 Forbidden" };
            let _ = socket.write_all(
                format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            );
        });
        port
    }

    #[test]
    fn a_token_signed_by_the_tool_is_accepted_by_a_loopback_server() {
        let port = admin_server();
        let shared = Shared::in_memory();
        let origins = vec![format!("http://127.0.0.1:{port}/")];
        let request = format!(
            "GET /admin HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {ALICE}\r\n\r\n"
        );
        let (ok, weak) = call(
            &shared,
            &origins,
            "jwt_attack",
            json!({"message": request, "attack": "weak_secret", "words": ["a", "secret"]}),
        );
        assert!(ok, "{weak}");
        assert_eq!(weak["secret"], "secret");
        let (ok, signed) = call(
            &shared,
            &origins,
            "jwt_sign",
            json!({"message": request, "claims": r#"{"sub":"alice","admin":true}"#, "secret": "secret"}),
        );
        assert!(ok, "{signed}");
        assert_eq!(signed["token"], ADMIN);
        assert_eq!(signed["changed"], true);
        let (ok, sent) = call(
            &shared,
            &origins,
            "send_one",
            json!({"host": "127.0.0.1", "port": port, "https": false, "request": signed["message"]}),
        );
        assert!(ok, "{sent}");
        assert!(sent.to_string().contains("200 OK"), "{sent}");
    }

    #[test]
    fn project_keys_sign_and_are_listed_without_their_material() {
        let shared = Shared::in_memory();
        jwt_keys::store(&shared)
            .update(|k| k.add("lab", "a-very-private-secret", true, false))
            .unwrap();
        let (ok, listed) = call(&shared, &[], "jwt_keys_list", json!({}));
        assert!(ok, "{listed}");
        assert_eq!(listed["keys"][0]["name"], "lab");
        let (ok, signed) = call(
            &shared,
            &[],
            "jwt_sign",
            json!({"token": ALICE, "key_id": "lab"}),
        );
        assert!(ok, "{signed}");
        let (ok, decoded) = call(
            &shared,
            &[],
            "jwt_decode",
            json!({"token": signed["token"], "key_id": "lab"}),
        );
        assert!(ok, "{decoded}");
        assert_eq!(decoded["tokens"][0]["signature_verified"], true);
        for answer in [&listed, &signed, &decoded] {
            assert!(!answer.to_string().contains("a-very-private"), "{answer}");
        }
        let (ok, same) = call(&shared, &[], "jwt_sign", json!({"token": ALICE}));
        assert!(ok, "{same}");
        assert_eq!(same["changed"], false);
        let (ok, none) = call(
            &shared,
            &[],
            "jwt_attack",
            json!({"token": ALICE, "attack": "none"}),
        );
        assert!(ok, "{none}");
        assert_eq!(none["forged"].as_array().map(Vec::len), Some(3));
        let (ok, refused) = call(&shared, &[], "jwt_decode", json!({}));
        assert!(!ok, "{refused}");
    }
}
