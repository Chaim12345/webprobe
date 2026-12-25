//! The JWT tools: decode, sign, attack, decrypt, encrypt, and list and edit
//! the stored keys. They send nothing. Key material never appears in an
//! answer: keys are named by id and described by their public half.

use serde_json::{Value, json};
use webprobe_support::jose::{Key, parse_key_with};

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
        "key_id": text("the id or name of a stored key (jwt_keys_list)"),
        "private_key": text("an RSA, EC or Ed25519 private key as PEM or JWK, not stored"),
        "key_password": text("the password of private_key, when it is an encrypted PEM block"),
        "private_key_path": text("or a file holding it, on the machine running WebProbe"),
        "public_key": text("an RSA, EC or Ed25519 public key as PEM, JWK or JWK set"),
    })
}

pub fn specs() -> Vec<ToolSpec> {
    let mut both = source_props();
    if let (Some(all), Some(more)) = (both.as_object_mut(), key_props().as_object()) {
        all.extend(more.clone());
    }
    let decrypting = both.clone();
    vec![
        ToolSpec::new(
            "jwt_decode",
            "Find the JSON Web Tokens of a message and decode header and claims. With a secret, public key or stored key, also say whether each signature verifies. An encrypted token (JWE) is listed with its header; jwt_decrypt reads it. Sends nothing.",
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
            "Forge a token in one step (none, embedded_jwk, alg_confusion, kid, zero_signature, empty_key, key_url) or try a word list as its HMAC secret (weak_secret). key_url sets a jku or x5u header to your URL: with a private key it signs with it and returns the key set to serve there. Sends nothing: send the result with send_one.",
            schema(
                both,
                json!({
                    "attack": text("none, embedded_jwk, alg_confusion, kid, zero_signature, empty_key, key_url or weak_secret"),
                    "url": text("key_url: the address the server is sent to"),
                    "url_header": text("key_url: jku (default) or x5u"),
                    "kid": text("kid: your own kid value, signed with secret"),
                    "wordlist_path": text("weak_secret: a file with one secret a line (default: the built-in list)"),
                    "words": {"type": "array", "items": {"type": "string"}, "description": "weak_secret: the secrets to try instead of a file"},
                }),
                &["attack"],
            ),
        ).reads(),
        ToolSpec::new(
            "jwt_decrypt",
            "Decrypt an encrypted JSON Web Token (JWE, five parts) with an RSA or EC private key, a shared key or a password (secret). Returns the plaintext, and its header and claims when it is itself a signed token. Sends nothing.",
            schema(decrypting.clone(), json!({}), &[]),
        ).reads(),
        ToolSpec::new(
            "jwt_encrypt",
            "Make an encrypted JSON Web Token (JWE) from plaintext, with an RSA or EC key, a shared key or a password (secret). With a message, the token at index is replaced by it: a signed token is wrapped as it is unless plaintext is given. Sends nothing.",
            schema(
                decrypting,
                json!({
                    "plaintext": text("what to encrypt (default: the token at index, giving a nested token)"),
                    "algorithm": text("key management: dir, A128KW/A192KW/A256KW, A128GCMKW/..., PBES2-HS256+A128KW/..., RSA-OAEP, RSA-OAEP-256, RSA1_5, ECDH-ES, ECDH-ES+A128KW/... (default: the old token's, else the first the key works with)"),
                    "encryption": text("content encryption: A128GCM, A192GCM, A256GCM, A128CBC-HS256, A192CBC-HS384, A256CBC-HS512 (default: the old token's, else A256GCM)"),
                    "header": text("the whole protected header as JSON text, instead of algorithm and encryption"),
                }),
                &[],
            ),
        ).reads(),
        ToolSpec::new(
            "jwt_keys_list",
            "The stored JWT keys: id, name, type, where each is kept (user: this user's own key store, outside every project; project: an older project file) and, for RSA and EC keys, the public key. Secrets and private keys are never returned.",
            json!({"type": "object", "properties": {}, "required": []}),
        ).reads(),
        ToolSpec::new(
            "jwt_keys_edit",
            "Change the user's JWT key store, a file only the user can read that no project carries. add: store a secret or a PEM or JWK key (RSA, EC P-256/P-384/P-521, Ed25519) under a name; an encrypted PEM key is opened with key_password and kept decrypted. generate: make a new key (RSA 2048, EC P-256, EC P-384, EC P-521, Ed25519 or secret). move_to_user: take a key out of the project file into the user's store. remove: delete a key.",
            json!({
                "type": "object",
                "properties": {
                    "action": text("add, generate, move_to_user or remove"),
                    "name": text("add, generate: the new key's name"),
                    "secret": text("add: an HMAC secret, shared key or password"),
                    "secret_base64": {"type": "boolean", "description": "add: the secret is base64"},
                    "key": text("add: an RSA, EC or Ed25519 key as PEM or JWK text"),
                    "key_password": text("add: the password of an encrypted PEM key"),
                    "key_path": text("add: a file with the PEM or JWK key"),
                    "type": text("generate: RSA 2048, EC P-256, EC P-384, EC P-521, Ed25519 or secret"),
                    "key_id": text("move_to_user, remove: the key's id"),
                },
                "required": ["action"],
            }),
        ).destroys(),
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
        let found = Found::alone(token.trim())
            .ok_or_else(|| bad("token is not a signed or encrypted JWT"))?;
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

/// The signed token of a call, or why it has none.
fn signed(at: &Found) -> Result<&Jwt, ToolError> {
    match at.jwe {
        Some(_) => Err(editor::JwtError::Encrypted.into()),
        None => Ok(&at.jwt),
    }
}

fn stored(ctx: &ToolCtx<'_>, id: &str) -> Result<JwtKey, ToolError> {
    jwt_keys::all(ctx.shared)
        .find(id)
        .cloned()
        .ok_or_else(|| bad(format!("no stored key is named {id}")))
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
        Some(t) => Material::Key(
            parse_key_with(&t, arg(args, "key_password")).map_err(jwt_keys::JwtKeyError::from)?,
        ),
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
            if let Some(jwe) = &f.jwe {
                return json!({
                    "index": index,
                    "location": f.location.label(),
                    "token": t.raw,
                    "encrypted": true,
                    "algorithm": jwe.alg(),
                    "encryption": jwe.enc(),
                    "header": t.header,
                });
            }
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
    let t = signed(at)?;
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
    let t = signed(at)?;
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
        "empty_key" => editor::attack(t, Attack::EmptyKey)?,
        "key_url" => editor::attack(
            t,
            Attack::KeyUrl {
                header: arg(args, "url_header").unwrap_or("jku"),
                url: arg(args, "url").ok_or_else(|| bad("key_url needs url"))?,
                key: key.filter(|k| k.is_private()),
            },
        )?,
        other => return Err(bad(format!("unknown attack {other}"))),
    };
    let rows: Vec<Value> = forged
        .iter()
        .map(|f| {
            let mut row = json!({"label": f.label});
            if let Some(serve) = &f.serve {
                row["serve_at_url"] = serve.as_str().into();
            }
            answer(row, message.as_deref(), at, &f.token)
        })
        .collect();
    Ok(json!({ "forged": rows }))
}

/// What a call gives to decrypt or encrypt with.
fn with_of(with: &Material) -> Result<editor::With<'_>, ToolError> {
    match with {
        Material::Nothing => Err(bad(
            "give secret (a shared key or password), private_key, public_key or key_id",
        )),
        Material::Secret(s) => Ok(editor::With::Secret(s)),
        Material::Key(k) => Ok(editor::With::Key(k)),
    }
}

/// Plaintext as an answer: text when it is UTF-8, and decoded when it is a
/// signed token.
fn plaintext_row(plain: &[u8]) -> Value {
    use base64::Engine;
    let mut row = json!({});
    match std::str::from_utf8(plain) {
        Ok(text) => {
            row["plaintext"] = text.into();
            if let Some(inner) = Jwt::parse(text.trim()) {
                row["nested_token"] = json!({
                    "algorithm": inner.alg(),
                    "header": inner.header,
                    "claims": serde_json::from_slice::<Value>(&inner.payload())
                        .unwrap_or_else(|_| editor::claims_text(&inner).into()),
                });
            }
        }
        Err(_) => {
            row["plaintext_base64"] = base64::engine::general_purpose::STANDARD
                .encode(plain)
                .into();
        }
    }
    row
}

fn decrypt(ctx: &ToolCtx<'_>, args: &Value) -> Result<Value, ToolError> {
    let (_, found) = tokens(ctx, args)?;
    // Without an index: the first encrypted token of the message.
    let at = match args.get("index") {
        Some(_) => chosen(&found, args)?,
        None => found
            .iter()
            .find(|f| f.jwe.is_some())
            .unwrap_or(chosen(&found, args)?),
    };
    let jwe = at
        .jwe
        .as_ref()
        .ok_or_else(|| bad("this token is signed, not encrypted: use jwt_decode"))?;
    let with = material(ctx, args)?;
    let plain = editor::decrypt(jwe, with_of(&with)?)?;
    let mut row = plaintext_row(&plain);
    row["location"] = at.location.label().into();
    row["algorithm"] = jwe.alg().into();
    row["encryption"] = jwe.enc().into();
    row["header"] = Value::Object(at.jwt.header.clone());
    Ok(row)
}

fn encrypt(ctx: &ToolCtx<'_>, args: &Value) -> Result<Value, ToolError> {
    let source = arg(args, "token").is_some()
        || arg(args, "message").is_some()
        || args.get("history_id").is_some();
    let (message, found) = if source {
        tokens(ctx, args)?
    } else {
        (None, Vec::new())
    };
    let at = if found.is_empty() {
        None
    } else {
        Some(chosen(&found, args)?)
    };
    let old = at.and_then(|f| f.jwe.as_ref());
    let material = material(ctx, args)?;
    let with = with_of(&material)?;
    // A signed token with no plaintext given is wrapped: a nested token.
    let nested = at.filter(|f| f.jwe.is_none() && arg(args, "plaintext").is_none());
    let plaintext = match (arg(args, "plaintext"), nested) {
        (Some(p), _) => p.as_bytes().to_vec(),
        (None, Some(f)) => f.jwt.raw.clone().into_bytes(),
        (None, None) => {
            return Err(bad(
                "jwt_encrypt needs plaintext, or a signed token to wrap",
            ));
        }
    };
    let header = match arg(args, "header") {
        Some(h) => h.to_string(),
        None => {
            let fits: Vec<&str> = match &material {
                Material::Key(k) => k.encryption_algorithms().to_vec(),
                _ => vec!["dir"],
            };
            let old_alg = old.map(editor::Jwe::alg).unwrap_or_default();
            let alg = match arg(args, "algorithm") {
                Some(alg) => alg,
                None if !old_alg.is_empty() => &old_alg,
                // An Ed25519 key signs and does nothing else.
                None => fits
                    .first()
                    .copied()
                    .ok_or_else(|| bad("this key signs; it cannot encrypt a token"))?,
            };
            let old_enc = old.map(editor::Jwe::enc).unwrap_or_default();
            let enc = arg(args, "encryption").unwrap_or(if old_enc.is_empty() {
                "A256GCM"
            } else {
                &old_enc
            });
            let old_header = old.map(editor::Jwe::header_text);
            editor::jwe_header(old_header.as_deref(), alg, enc, nested.is_some())
        }
    };
    let token = editor::encrypt(&header, &plaintext, with)?;
    let mut row = json!({ "token": token });
    if let (Some(message), Some(at)) = (message.as_deref(), at) {
        row = answer(row, Some(message), at, &token);
        row["location"] = at.location.label().into();
    }
    Ok(row)
}

fn keys_list(ctx: &ToolCtx<'_>) -> Value {
    let store = jwt_keys::store(ctx.shared);
    let mut out = json!({ "keys": store.all().public_info() });
    if let Some(file) = store.user_file() {
        out["user_store"] = file.display().to_string().into();
    }
    if let Some(problem) = store.user_problem() {
        out["user_store_problem"] = problem.into();
    }
    out
}

fn keys_edit(ctx: &ToolCtx<'_>, args: &Value) -> Result<Value, ToolError> {
    let store = jwt_keys::store(ctx.shared);
    let name = || arg(args, "name").ok_or_else(|| bad("give the key a name"));
    let id = || arg(args, "key_id").ok_or_else(|| bad("give key_id"));
    let added = |id: String| {
        let all = store.all();
        let info = all.find(&id).map(JwtKey::public_info);
        json!({ "added": info, "store": "user" })
    };
    match arg(args, "action") {
        Some("add") => {
            let id = match arg(args, "secret") {
                Some(secret) => {
                    let base64 = args["secret_base64"].as_bool().unwrap_or(false);
                    store.add(name()?, secret, true, base64)?
                }
                None => {
                    let text = key_text(args, "key")?
                        .ok_or_else(|| bad("add needs secret, key or key_path"))?;
                    store.add_key(name()?, &text, arg(args, "key_password"))?
                }
            };
            Ok(added(id))
        }
        Some("generate") => {
            let kind = arg(args, "type").ok_or_else(|| bad("generate needs type"))?;
            Ok(added(store.generate(name()?, kind)?))
        }
        Some("move_to_user") => {
            store.move_to_user(id()?)?;
            Ok(json!({ "moved": id()?, "store": "user" }))
        }
        Some("remove") => Ok(json!({ "removed": store.remove(id()?)? })),
        _ => Err(bad("action is add, generate, move_to_user or remove")),
    }
}

/// Handle one of [`specs`]' tools; `None` means another module owns the name.
pub fn execute(ctx: &mut ToolCtx<'_>, call: &ToolCall) -> Option<ToolOutcome> {
    let args = &call.args;
    let result = match call.name.as_str() {
        "jwt_decode" => decode(ctx, args),
        "jwt_sign" => sign(ctx, args),
        "jwt_attack" => attack(ctx, args),
        "jwt_decrypt" => decrypt(ctx, args),
        "jwt_encrypt" => encrypt(ctx, args),
        "jwt_keys_list" => Ok(keys_list(ctx)),
        "jwt_keys_edit" => keys_edit(ctx, args),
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

    fn rfc_vectors() -> Value {
        serde_json::from_str(include_str!("../../../../support/src/jwe_rfc_vectors.json")).unwrap()
    }

    #[test]
    fn an_encrypted_token_of_the_rfc_is_listed_and_decrypted() {
        let shared = Shared::in_memory();
        let all = rfc_vectors();
        let case = &all["rfc7516_a"][2];
        let token = case["compact"].as_str().unwrap();
        let message = format!("GET / HTTP/1.1\r\nHost: h.test\r\nCookie: s={token}\r\n\r\n");
        let (ok, decoded) = call(&shared, &[], "jwt_decode", json!({"message": message}));
        assert!(ok, "{decoded}");
        assert_eq!(decoded["tokens"][0]["encrypted"], true);
        assert_eq!(decoded["tokens"][0]["encryption"], "A128CBC-HS256");
        assert_eq!(decoded["tokens"][0]["location"], "cookie s");

        let key = json!({"message": message, "secret": case["jwk"]["k"], "secret_base64": true});
        let (ok, plain) = call(&shared, &[], "jwt_decrypt", key);
        assert!(ok, "{plain}");
        assert_eq!(plain["plaintext"], case["plaintext"]);
        assert_eq!(plain["algorithm"], "A128KW");

        let (ok, wrong) = call(
            &shared,
            &[],
            "jwt_decrypt",
            json!({"token": token, "secret": "0123456789abcdef"}),
        );
        assert!(!ok && wrong.to_string().contains("not the key"), "{wrong}");
        let (ok, none) = call(&shared, &[], "jwt_decrypt", json!({"token": token}));
        assert!(!ok && none.to_string().contains("give secret"), "{none}");
        // Signing and attacking need the token decrypted first.
        for tool in ["jwt_sign", "jwt_attack"] {
            let (ok, refused) = call(
                &shared,
                &[],
                tool,
                json!({"token": token, "attack": "none"}),
            );
            assert!(
                !ok && refused.to_string().contains("decrypt it first"),
                "{refused}"
            );
        }
        let (ok, signed) = call(
            &shared,
            &[],
            "jwt_decrypt",
            json!({"token": ALICE, "secret": "s"}),
        );
        assert!(
            !ok && signed.to_string().contains("signed, not encrypted"),
            "{signed}"
        );
    }

    #[test]
    fn a_key_of_the_users_store_wraps_a_token_and_reads_it_back() {
        let shared = Shared::in_memory();
        let (ok, made) = call(
            &shared,
            &[],
            "jwt_keys_edit",
            json!({"action": "generate", "name": "enc", "type": "EC P-256"}),
        );
        assert!(ok, "{made}");
        assert_eq!(made["added"]["type"], "EC P-256");
        assert_eq!(made["added"]["encryption_algorithms"][0], "ECDH-ES");
        assert!(!made.to_string().contains("PRIVATE KEY"), "{made}");
        // Not in the project's section: a saved project carries no key.
        assert!(jwt_keys::current(&shared).is_empty());

        let message =
            format!("GET / HTTP/1.1\r\nHost: h.test\r\nAuthorization: Bearer {ALICE}\r\n\r\n");
        let (ok, wrapped) = call(
            &shared,
            &[],
            "jwt_encrypt",
            json!({"message": message, "key_id": "enc", "encryption": "A128GCM"}),
        );
        assert!(ok, "{wrapped}");
        let token = wrapped["token"].as_str().unwrap();
        assert_eq!(token.split('.').count(), 5);
        let rewritten = wrapped["message"].as_str().unwrap();
        assert!(rewritten.contains(&format!("Bearer {token}\r\n")) && !rewritten.contains(ALICE));

        let (ok, read) = call(
            &shared,
            &[],
            "jwt_decrypt",
            json!({"message": rewritten, "key_id": "enc"}),
        );
        assert!(ok, "{read}");
        assert_eq!(read["plaintext"], ALICE);
        assert_eq!(read["header"]["cty"], "JWT");
        assert_eq!(read["nested_token"]["claims"]["sub"], "alice");

        // Plain text under a password, with the header written by hand.
        let (ok, sealed) = call(
            &shared,
            &[],
            "jwt_encrypt",
            json!({
                "plaintext": "{\"admin\":true}",
                "secret": "pass phrase",
                "header": r#"{"alg":"PBES2-HS256+A128KW","enc":"A128CBC-HS256","p2c":1000}"#,
            }),
        );
        assert!(ok, "{sealed}");
        let (ok, opened) = call(
            &shared,
            &[],
            "jwt_decrypt",
            json!({"token": sealed["token"], "secret": "pass phrase"}),
        );
        assert!(ok, "{opened}");
        assert_eq!(opened["plaintext"], "{\"admin\":true}");
    }

    #[test]
    fn the_key_store_is_edited_and_never_shows_material() {
        let shared = Shared::in_memory();
        let store = jwt_keys::store(&shared);
        let old = store
            .update(|k| k.add("team", "an-old-project-secret", true, false))
            .unwrap();
        let (ok, added) = call(
            &shared,
            &[],
            "jwt_keys_edit",
            json!({"action": "add", "name": "mine", "secret": "a-very-private-secret"}),
        );
        assert!(ok, "{added}");
        let (ok, listed) = call(&shared, &[], "jwt_keys_list", json!({}));
        assert!(ok, "{listed}");
        assert_eq!(listed["keys"][0]["name"], "mine");
        assert_eq!(listed["keys"][0]["store"], "user");
        assert_eq!(listed["keys"][1]["store"], "project");

        let (ok, moved) = call(
            &shared,
            &[],
            "jwt_keys_edit",
            json!({"action": "move_to_user", "key_id": old}),
        );
        assert!(ok, "{moved}");
        assert!(jwt_keys::current(&shared).is_empty());
        let (_, listed) = call(&shared, &[], "jwt_keys_list", json!({}));
        assert_eq!(listed["keys"][1]["store"], "user");

        let (ok, removed) = call(
            &shared,
            &[],
            "jwt_keys_edit",
            json!({"action": "remove", "key_id": old}),
        );
        assert!(ok && removed["removed"] == true, "{removed}");
        let (ok, unknown) = call(&shared, &[], "jwt_keys_edit", json!({"action": "drop"}));
        assert!(!ok, "{unknown}");
        for answer in [&added, &listed, &moved] {
            let text = answer.to_string();
            assert!(
                !text.contains("private-secret") && !text.contains("project-secret"),
                "{text}"
            );
        }
    }

    /// #1752: P-521 and Ed25519 keys are generated, sign, verify and, for
    /// P-521, wrap a token; the RFCs' own keys work as stored keys.
    #[test]
    fn p521_and_ed25519_keys_sign_verify_and_wrap() {
        let shared = Shared::in_memory();
        for (kind, alg, wraps) in [("EC P-521", "ES512", true), ("Ed25519", "EdDSA", false)] {
            let (ok, made) = call(
                &shared,
                &[],
                "jwt_keys_edit",
                json!({"action": "generate", "name": kind, "type": kind}),
            );
            assert!(ok, "{made}");
            assert_eq!(made["added"]["type"], kind);
            assert_eq!(made["added"]["algorithms"][0], alg);
            assert!(!made.to_string().contains("PRIVATE KEY"), "{made}");
            let (ok, signed) = call(
                &shared,
                &[],
                "jwt_sign",
                json!({"token": ALICE, "key_id": kind}),
            );
            assert!(ok, "{signed}");
            let (ok, decoded) = call(
                &shared,
                &[],
                "jwt_decode",
                json!({"token": signed["token"], "key_id": kind}),
            );
            assert!(ok, "{decoded}");
            assert_eq!(decoded["tokens"][0]["header"]["alg"], alg);
            assert_eq!(decoded["tokens"][0]["signature_verified"], true);
            let (ok, wrapped) = call(
                &shared,
                &[],
                "jwt_encrypt",
                json!({"plaintext": "hello", "key_id": kind, "encryption": "A256GCM"}),
            );
            assert_eq!(ok, wraps, "{wrapped}");
            if wraps {
                let (ok, read) = call(
                    &shared,
                    &[],
                    "jwt_decrypt",
                    json!({"token": wrapped["token"], "key_id": kind}),
                );
                assert!(ok, "{read}");
                assert_eq!(read["plaintext"], "hello");
            }
        }
        // RFC 8037, appendix A: the RFC's key gives the RFC's token.
        let rfc: Value = serde_json::from_str(include_str!(
            "../../../../support/src/jose_rfc_vectors.json"
        ))
        .unwrap();
        let v = &rfc["rfc8037"];
        let jws = v["a4_jws"].as_str().unwrap();
        let (ok, decoded) = call(
            &shared,
            &[],
            "jwt_decode",
            json!({"token": jws, "public_key": v["a2_public_jwk"].to_string()}),
        );
        assert!(ok, "{decoded}");
        assert_eq!(decoded["tokens"][0]["signature_verified"], true);
        // RFC 7515, appendix A.4: the ES512 example verifies.
        let v = &rfc["rfc7515_a4"];
        let (ok, decoded) = call(
            &shared,
            &[],
            "jwt_decode",
            json!({"token": v["jws"], "public_key": v["jwk"].to_string()}),
        );
        assert!(ok, "{decoded}");
        assert_eq!(decoded["tokens"][0]["signature_verified"], true);
    }

    /// #1752: an encrypted PEM key is added with its password and kept as a
    /// plain key in the user's store. RFC 7914, section 13.
    #[test]
    fn an_encrypted_key_is_added_with_its_password() {
        let shared = Shared::in_memory();
        let rfc: Value = serde_json::from_str(include_str!(
            "../../../../support/src/jose_rfc_vectors.json"
        ))
        .unwrap();
        let v = &rfc["rfc7914_13"];
        let pem = format!(
            "-----BEGIN {0}-----\n{1}\n-----END {0}-----\n",
            v["key"]["label"].as_str().unwrap(),
            v["key"]["base64"].as_str().unwrap()
        );
        let (ok, refused) = call(
            &shared,
            &[],
            "jwt_keys_edit",
            json!({"action": "add", "name": "rfc", "key": pem}),
        );
        assert!(
            !ok && refused.to_string().contains("give its password"),
            "{refused}"
        );
        let (ok, wrong) = call(
            &shared,
            &[],
            "jwt_keys_edit",
            json!({"action": "add", "name": "rfc", "key": pem, "key_password": "Hare"}),
        );
        assert!(
            !ok && wrong.to_string().contains("does not open the key"),
            "{wrong}"
        );
        let (ok, added) = call(
            &shared,
            &[],
            "jwt_keys_edit",
            json!({"action": "add", "name": "rfc", "key": pem, "key_password": v["password"]}),
        );
        assert!(ok, "{added}");
        assert_eq!(added["added"]["type"], "EC P-256");
        assert_eq!(added["added"]["can_sign"], true);
        let (ok, signed) = call(
            &shared,
            &[],
            "jwt_sign",
            json!({"token": ALICE, "key_id": "rfc"}),
        );
        assert!(ok, "{signed}");
        // The key given for one call, still encrypted.
        let (ok, once) = call(
            &shared,
            &[],
            "jwt_sign",
            json!({"token": ALICE, "private_key": pem, "key_password": v["password"]}),
        );
        assert!(ok, "{once}");
        for answer in [&refused, &wrong, &added, &signed, &once] {
            let text = answer.to_string();
            assert!(
                !text.contains("Rabbit") && !text.contains("PRIVATE KEY"),
                "{text}"
            );
        }
    }

    #[test]
    fn the_key_url_attack_returns_the_key_set_to_serve() {
        let shared = Shared::in_memory();
        call(
            &shared,
            &[],
            "jwt_keys_edit",
            json!({"action": "generate", "name": "k", "type": "EC P-256"}),
        );
        let (ok, made) = call(
            &shared,
            &[],
            "jwt_attack",
            json!({"token": ALICE, "attack": "key_url", "url": "https://a.test/jwks", "key_id": "k"}),
        );
        assert!(ok, "{made}");
        let row = &made["forged"][0];
        let set: Value = serde_json::from_str(row["serve_at_url"].as_str().unwrap()).unwrap();
        let token = Jwt::parse(row["token"].as_str().unwrap()).unwrap();
        assert_eq!(token.header["jku"], "https://a.test/jwks");
        assert_eq!(set["keys"][0]["kid"], token.header["kid"]);
        let (ok, empty) = call(
            &shared,
            &[],
            "jwt_attack",
            json!({"token": ALICE, "attack": "empty_key"}),
        );
        assert!(
            ok && empty["forged"].as_array().unwrap().len() == 3,
            "{empty}"
        );
    }
}
