//! The Rust side of `pm`: every call a script's JavaScript makes to WebProbe
//! ends in [`Host::call`]. It works on the run's own copies and writes down
//! what the script did, so it needs no engine and no part of the project.
//!
//! Bytes cross as hexadecimal text.

use super::super::{Vars, guid, resolve, sign_jwt};
use super::send::header_list;
use super::{
    About, Answer, Effect, Next, ScriptErr, ScriptInput, ScriptOutcome, ScriptRequest, TestOutcome,
};
use serde_json::{Map, Value, json};
use std::collections::VecDeque;
use webprobe_codec::decoder_ops::{Op, hash_bytes_hex};
use webprobe_support::{jwt, util};

/// The largest response body a script can read.
const MAX_BODY: usize = 10 << 20;
/// What a script may leave behind in all: variables, headers, test names,
/// notes. The engine's memory limit does not cover these.
const MAX_HELD: usize = 16 << 20;
const MAX_TESTS: usize = 1000;
/// Requests one script can send.
const MAX_SENDS: u64 = 50;
const MAX_CONSOLE_LINES: usize = 1000;
const MAX_CONSOLE_BYTES: usize = 256 << 10;

/// One script's side of the conversation.
pub struct Host {
    vars: Vars,
    request: Vec<u8>,
    response: Option<Answer>,
    about: About,
    out: ScriptOutcome,
    held: usize,
    console_bytes: usize,
    /// Requests asked for and not sent yet, by number.
    asks: VecDeque<(u64, ScriptRequest)>,
    asked: u64,
}

impl Host {
    pub fn new(input: ScriptInput) -> Host {
        Host {
            vars: input.vars,
            request: input.request,
            response: input.response,
            about: input.rules.about,
            out: ScriptOutcome::default(),
            held: 0,
            console_bytes: 0,
            asks: VecDeque::new(),
            asked: 0,
        }
    }

    /// What the script did, once it has ended; `ended` says why it ended
    /// early, if it did.
    pub fn finish(&mut self, ended: Option<String>) -> ScriptOutcome {
        self.out.ended = ended;
        std::mem::take(&mut self.out)
    }

    /// [`Host::call`] as the engine makes it: the arguments as a JSON array,
    /// and the answer as `{"ok": value}` or `{"err": why}`.
    pub fn call_json(&mut self, op: &str, args: &str) -> String {
        let answer = serde_json::from_str::<Vec<Value>>(args)
            .map_err(|e| ScriptErr(e.to_string()))
            .and_then(|args| self.call(op, &args));
        match answer {
            Ok(v) => json!({ "ok": v }),
            Err(why) => json!({ "err": why.0 }),
        }
        .to_string()
    }

    /// Do `op` for the script.
    pub fn call(&mut self, op: &str, args: &[Value]) -> Result<Value, ScriptErr> {
        let text = |i: usize| args.get(i).and_then(Value::as_str).unwrap_or_default();
        let owned = |i: usize| text(i).to_string();
        match op {
            "var.get" => Ok(self.vars.get(text(0)).map_or(Value::Null, Value::from)),
            "var.all" => Ok(self
                .vars
                .0
                .iter()
                .map(|(k, v)| (k.clone(), Value::from(v.as_str())))
                .collect::<Map<_, _>>()
                .into()),
            "var.set" => self.act(Effect::SetVar {
                name: owned(0),
                value: owned(1),
            }),
            "var.unset" => self.act(Effect::UnsetVar { name: owned(0) }),
            "var.resolve" => self.resolve(text(0)).map(Value::from),
            "request" => Ok(self.request_parts()),
            "header.set" => self.edit(Effect::SetHeader {
                name: owned(0),
                value: owned(1),
            }),
            "header.remove" => self.edit(Effect::RemoveHeader { name: owned(0) }),
            "response" => self.answer().map(parts_of),
            "response.body" => body_of(self.answer()?).map(Value::from),
            "send" => self.ask(text(0), text(1), args.get(2), text(3)),
            "test.start" => self.start_test(text(0)),
            "test.end" => self.end_test(args.first(), text(1), text(2)),
            "console" => {
                self.console(text(0));
                Ok(Value::Null)
            }
            "note" => {
                self.hold(text(0).len())?;
                if !self.out.notes.iter().any(|n| n == text(0)) {
                    self.out.notes.push(owned(0));
                }
                Ok(Value::Null)
            }
            "bytes.from" => from_text(text(0), text(1)).map(|b| util::hex_encode(&b).into()),
            "bytes.to" => to_text(&bytes(text(0))?, text(1)).map(Value::from),
            "hash" => hash(text(0), bytes(text(1))?).map(Value::from),
            "hmac" => hmac(text(0), &bytes(text(1))?, &bytes(text(2))?).map(Value::from),
            "jwt.sign" => sign_jwt(text(0), text(1).as_bytes(), text(2)).map(Value::from),
            "uuid" => Ok(guid().into()),
            "info" => Ok(json!({
                "eventName": if self.response.is_some() { "test" } else { "prerequest" },
                "iteration": self.about.iteration,
                "iterationCount": self.about.iterations,
                "requestName": self.about.request_name,
                "requestId": self.about.request_id,
            })),
            "next" => {
                self.out.next = Some(match args.first() {
                    Some(Value::String(name)) => Next::Request(name.clone()),
                    _ => Next::End,
                });
                Ok(Value::Null)
            }
            "skip" => {
                if self.response.is_some() {
                    return Err("the request has been sent and cannot be skipped".into());
                }
                self.out.skip = true;
                Ok(Value::Null)
            }
            _ => Err(format!("there is no host call {op}").into()),
        }
    }

    /// Count `n` more bytes the script leaves behind.
    fn hold(&mut self, n: usize) -> Result<(), ScriptErr> {
        // A few bytes each even when empty, or a loop could add without end.
        self.held = self.held.saturating_add(n).saturating_add(64);
        if self.held > MAX_HELD {
            return Err(
                format!("the script set more than {} MiB of values", MAX_HELD >> 20).into(),
            );
        }
        Ok(())
    }

    fn act(&mut self, effect: Effect) -> Result<Value, ScriptErr> {
        self.hold(match &effect {
            Effect::SetVar { name, value } | Effect::SetHeader { name, value } => {
                name.len() + value.len()
            }
            Effect::UnsetVar { name } | Effect::RemoveHeader { name } => name.len(),
        })?;
        effect.apply(&mut self.vars, &mut self.request);
        self.out.effects.push(effect);
        Ok(Value::Null)
    }

    /// Change the request, while it can still be changed.
    fn edit(&mut self, effect: Effect) -> Result<Value, ScriptErr> {
        if self.response.is_some() {
            return Err("the request can only be changed before it is sent".into());
        }
        self.act(effect)
    }

    fn resolve(&self, text: &str) -> Result<String, ScriptErr> {
        let longest = self.vars.0.values().map(String::len).max().unwrap_or(0);
        let names = text.matches("{{").count();
        if names.saturating_mul(longest).saturating_add(text.len()) > MAX_HELD {
            return Err("the text with its variables would be too long".into());
        }
        Ok(resolve(text, &self.vars))
    }

    fn request_parts(&self) -> Value {
        let parts = util::parse_http(&self.request);
        let mut first = parts.first.split_whitespace();
        let body = &self.request[parts.head_len.min(self.request.len())..];
        json!({
            "method": first.next().unwrap_or(""),
            "url": first.next().unwrap_or(""),
            "headers": parts.headers,
            "body": String::from_utf8_lossy(body),
        })
    }

    fn answer(&self) -> Result<&Answer, ScriptErr> {
        self.response
            .as_ref()
            .ok_or_else(|| "pm.response is only there after the request".into())
    }

    /// Put a request in line; the engine sends it when the script's own code
    /// has run. The answer is its number.
    fn ask(
        &mut self,
        method: &str,
        url: &str,
        headers: Option<&Value>,
        body: &str,
    ) -> Result<Value, ScriptErr> {
        if self.asked >= MAX_SENDS {
            return Err(format!("a script can send {MAX_SENDS} requests at most").into());
        }
        let mut request = ScriptRequest {
            method: method.to_string(),
            url: self.resolve(url)?,
            headers: headers.map(header_list).unwrap_or_default(),
            body: self.resolve(body)?.into_bytes(),
        };
        for (_, value) in &mut request.headers {
            *value = self.resolve(value)?;
        }
        self.hold(request.url.len() + request.body.len())?;
        self.asked += 1;
        self.asks.push_back((self.asked, request));
        Ok(self.asked.into())
    }

    /// The next request to send, with its number.
    pub fn next_ask(&mut self) -> Option<(u64, ScriptRequest)> {
        self.asks.pop_front()
    }

    /// A test begins: it has failed until it says otherwise, so one that
    /// never ends does not pass.
    fn start_test(&mut self, name: &str) -> Result<Value, ScriptErr> {
        if self.out.tests.len() >= MAX_TESTS {
            return Err(format!("a script can run {MAX_TESTS} tests at most").into());
        }
        self.hold(name.len())?;
        let at = self.out.tests.len();
        let unfinished = TestOutcome::Failed("it did not finish".into());
        self.out.tests.push((name.to_string(), unfinished));
        Ok(at.into())
    }

    fn end_test(&mut self, at: Option<&Value>, how: &str, why: &str) -> Result<Value, ScriptErr> {
        self.hold(why.len())?;
        let slot = at
            .and_then(Value::as_u64)
            .and_then(|i| self.out.tests.get_mut(usize::try_from(i).ok()?))
            .ok_or("there is no such test")?;
        slot.1 = match how {
            "passed" => TestOutcome::Passed,
            "not run" => TestOutcome::NotRun(why.to_string()),
            _ => TestOutcome::Failed(why.to_string()),
        };
        Ok(Value::Null)
    }

    /// Keep a console line. Past the limit lines are dropped, and the last
    /// one kept says so: printing too much is no reason to fail.
    fn console(&mut self, line: &str) {
        if self.console_bytes > MAX_CONSOLE_BYTES {
            return;
        }
        self.console_bytes += line.len();
        if self.console_bytes > MAX_CONSOLE_BYTES || self.out.console.len() >= MAX_CONSOLE_LINES {
            self.console_bytes = usize::MAX;
            self.out.console.push("(the rest is left out)".into());
            return;
        }
        self.out.console.push(line.to_string());
    }
}

/// A response as the prelude takes it, without the body.
pub fn parts_of(answer: &Answer) -> Value {
    let parts = util::parse_http(&answer.raw);
    let mut first = parts.first.splitn(3, ' ').skip(1);
    let code = first.next().and_then(|s| s.trim().parse::<u16>().ok());
    json!({
        "code": code.unwrap_or(0),
        "status": first.next().unwrap_or(""),
        "headers": parts.headers,
        "size": crate::subdomains::body_of(&answer.raw).len(),
        "time": answer.time_ms,
    })
}

/// A response's body as text, if a script may read that much.
pub fn body_of(answer: &Answer) -> Result<String, ScriptErr> {
    let body = crate::subdomains::body_of(&answer.raw);
    if body.len() > MAX_BODY {
        return Err(format!(
            "the response body is larger than the {} MiB a script can read",
            MAX_BODY >> 20
        )
        .into());
    }
    Ok(String::from_utf8_lossy(&body).into_owned())
}

fn bytes(hex: &str) -> Result<Vec<u8>, ScriptErr> {
    util::hex_decode(hex).map_err(ScriptErr)
}

/// The bytes `text` stands for in an encoding.
fn from_text(text: &str, encoding: &str) -> Result<Vec<u8>, ScriptErr> {
    match encoding {
        "utf8" => Ok(text.as_bytes().to_vec()),
        "latin1" => text
            .chars()
            .map(|c| u8::try_from(u32::from(c)))
            .collect::<Result<_, _>>()
            .map_err(|_| "a character is outside Latin-1".into()),
        "hex" => bytes(text),
        "base64" => util::b64_decode(text).map_err(ScriptErr),
        "base64url" => {
            util::b64_decode(&text.replace('-', "+").replace('_', "/")).map_err(ScriptErr)
        }
        _ => Err(unknown_encoding(encoding)),
    }
}

fn to_text(data: &[u8], encoding: &str) -> Result<String, ScriptErr> {
    match encoding {
        "utf8" => Ok(String::from_utf8_lossy(data).into_owned()),
        "latin1" => Ok(data.iter().map(|b| char::from(*b)).collect()),
        "hex" => Ok(util::hex_encode(data)),
        "base64" => Ok(util::b64_encode(data)),
        "base64url" => Ok(super::super::b64url(data)),
        _ => Err(unknown_encoding(encoding)),
    }
}

fn unknown_encoding(encoding: &str) -> ScriptErr {
    format!("unknown encoding {encoding}: use utf8, latin1, hex, base64 or base64url").into()
}

fn hash(algorithm: &str, data: Vec<u8>) -> Result<String, ScriptErr> {
    use sha2::Digest;
    match algorithm {
        "md5" => hash_bytes_hex(Op::Md5, data),
        "sha1" => hash_bytes_hex(Op::Sha1, data),
        "sha256" => Some(util::hex_encode(&sha2::Sha256::digest(&data))),
        "sha384" => Some(util::hex_encode(&sha2::Sha384::digest(&data))),
        "sha512" => Some(util::hex_encode(&sha2::Sha512::digest(&data))),
        _ => None,
    }
    .ok_or_else(|| {
        format!("unknown hash {algorithm}: use md5, sha1, sha256, sha384 or sha512").into()
    })
}

fn hmac(algorithm: &str, key: &[u8], data: &[u8]) -> Result<String, ScriptErr> {
    match algorithm {
        "sha1" => Some(jwt::hmac_sha1(key, data)),
        "sha256" => jwt::hmac_for("HS256", key, data),
        "sha384" => jwt::hmac_for("HS384", key, data),
        "sha512" => jwt::hmac_for("HS512", key, data),
        _ => None,
    }
    .map(|mac| util::hex_encode(&mac))
    .ok_or_else(|| format!("unknown HMAC {algorithm}: use sha1, sha256, sha384 or sha512").into())
}
