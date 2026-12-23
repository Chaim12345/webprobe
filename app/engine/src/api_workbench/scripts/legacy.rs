//! The first script interpreter: a hand-written subset of Postman's `pm`
//! dialect, one statement at a time. See [`run_script`] for what it knows.

use super::super::{Vars, guid, iso_now, resolve, scalar};
use super::{Effect, ScriptEngine, ScriptErr, ScriptInput, ScriptOutcome, ScriptPort, TestOutcome};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::sync::Arc;
use webprobe_support::util;

type Res<T> = std::result::Result<T, ScriptErr>;

/// A script while it runs: its own copies, and what it has done so far.
struct ScriptRun {
    vars: Vars,
    request: Vec<u8>,
    response: Option<Arc<[u8]>>,
    effects: Vec<Effect>,
    tests: Vec<(String, TestOutcome)>,
}

impl ScriptRun {
    fn act(&mut self, effect: Effect) {
        effect.apply(&mut self.vars, &mut self.request);
        self.effects.push(effect);
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Ident(String),
    Str(String),
    Template(String),
    Num(f64),
    P(char),
    /// `===`, `==`, `!==`, `!=`, `=>`, `&&`, `||`.
    Op(&'static str),
}

fn lex(src: &str) -> Res<Vec<Tok>> {
    let c: Vec<char> = src.chars().collect();
    let mut i = 0;
    let mut out = Vec::new();
    while i < c.len() {
        let ch = c[i];
        if ch.is_whitespace() {
            i += 1;
        } else if ch.is_ascii_alphabetic() || ch == '_' || ch == '$' {
            let s = i;
            while i < c.len() && (c[i].is_ascii_alphanumeric() || c[i] == '_' || c[i] == '$') {
                i += 1;
            }
            out.push(Tok::Ident(c[s..i].iter().collect()));
        } else if ch.is_ascii_digit() {
            let s = i;
            while i < c.len() && (c[i].is_ascii_digit() || c[i] == '.') {
                i += 1;
            }
            let t: String = c[s..i].iter().collect();
            out.push(Tok::Num(t.parse().map_err(|_| format!("bad number {t}"))?));
        } else if ch == '"' || ch == '\'' || ch == '`' {
            let q = ch;
            i += 1;
            let mut s = String::new();
            loop {
                let Some(&d) = c.get(i) else {
                    return Err("unterminated string".into());
                };
                i += 1;
                if d == q {
                    break;
                }
                if d == '\\' {
                    let e = c.get(i).copied().unwrap_or('\\');
                    i += 1;
                    s.push(match e {
                        'n' => '\n',
                        't' => '\t',
                        'r' => '\r',
                        other => other,
                    });
                } else {
                    s.push(d);
                }
            }
            out.push(if q == '`' {
                Tok::Template(s)
            } else {
                Tok::Str(s)
            });
        } else {
            let rest: String = c[i..c.len().min(i + 3)].iter().collect();
            let op = ["===", "!==", "==", "!=", "=>", "&&", "||"]
                .into_iter()
                .find(|o| rest.starts_with(o));
            match op {
                Some(o) => {
                    i += o.len();
                    out.push(Tok::Op(o));
                }
                None => {
                    i += 1;
                    out.push(Tok::P(ch));
                }
            }
        }
    }
    Ok(out)
}

/// Script source without comments, split into statements at top-level
/// `;` and line ends.
fn statements(src: &str) -> Vec<String> {
    let c: Vec<char> = src.chars().collect();
    let (mut out, mut cur) = (Vec::new(), String::new());
    let (mut depth, mut i) = (0i32, 0);
    let mut quote: Option<char> = None;
    while i < c.len() {
        let ch = c[i];
        if let Some(q) = quote {
            cur.push(ch);
            if ch == '\\' {
                if let Some(&n) = c.get(i + 1) {
                    cur.push(n);
                    i += 1;
                }
            } else if ch == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if ch == '/' && c.get(i + 1) == Some(&'/') {
            while i < c.len() && c[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if ch == '/' && c.get(i + 1) == Some(&'*') {
            i += 2;
            while i + 1 < c.len() && !(c[i] == '*' && c[i + 1] == '/') {
                i += 1;
            }
            i += 2;
            continue;
        }
        match ch {
            '"' | '\'' | '`' => quote = Some(ch),
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            _ => {}
        }
        if depth <= 0 && (ch == ';' || ch == '\n') {
            if !cur.trim().is_empty() {
                out.push(cur.trim().to_string());
            }
            cur.clear();
        } else {
            cur.push(ch);
        }
        i += 1;
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

/// A value while a script runs: data, or one of the built-in objects
/// (`pm`, `pm.environment`, `JSON`, ...) named by its path.
#[derive(Clone, Debug, PartialEq)]
enum V {
    Data(Value),
    Obj(String),
    /// `pm.expect(value)` and the chain after it; `neg` after `.not`.
    Expect(Value, bool),
    /// `pm.response.to` and the chain after it.
    RespExpect(bool),
}

/// Words of a chai chain that change nothing.
const CHAIN_WORDS: &[&str] = &[
    "to", "be", "been", "is", "that", "which", "and", "has", "have", "with", "at", "of", "same",
    "but", "does", "still", "deep", "nested", "own", "itself",
];

fn assert_err(neg: bool, what: String) -> ScriptErr {
    ScriptErr(format!(
        "AssertionError: expected {}{what}",
        if neg { "not " } else { "" }
    ))
}

fn show(v: &Value) -> String {
    let t = v.to_string();
    if t.chars().count() > 60 {
        format!("{}...", t.chars().take(60).collect::<String>())
    } else {
        t
    }
}

fn as_f64(v: &Value) -> f64 {
    v.as_f64()
        .unwrap_or_else(|| to_text(v).trim().parse().unwrap_or(f64::NAN))
}

fn includes(hay: &Value, needle: &Value) -> bool {
    match (hay, needle) {
        (Value::Array(a), n) => a.contains(n),
        (Value::Object(o), Value::Object(n)) => n.iter().all(|(k, v)| o.get(k) == Some(v)),
        (Value::Object(o), n) => o.contains_key(&to_text(n)),
        (h, n) => to_text(h).contains(&to_text(n)),
    }
}

fn type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

const OBJECTS: &[&str] = &[
    "pm",
    "pm.environment",
    "pm.variables",
    "pm.collectionVariables",
    "pm.globals",
    "pm.iterationData",
    "pm.response",
    "pm.response.headers",
    "pm.request",
    "pm.request.headers",
    "postman",
    "JSON",
    "Date",
    "Math",
    "console",
    "crypto",
];

const SCOPES: &[&str] = &[
    "pm.environment",
    "pm.variables",
    "pm.collectionVariables",
    "pm.globals",
    "pm.iterationData",
];

struct Interp {
    run: ScriptRun,
    locals: BTreeMap<String, Value>,
}

struct Parser<'t> {
    t: &'t [Tok],
    i: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<&Tok> {
        self.t.get(self.i)
    }
    fn eat_p(&mut self, ch: char) -> bool {
        if self.peek() == Some(&Tok::P(ch)) {
            self.i += 1;
            true
        } else {
            false
        }
    }
    fn expect_p(&mut self, ch: char) -> Res<()> {
        if self.eat_p(ch) {
            Ok(())
        } else {
            Err(format!("expected '{ch}'").into())
        }
    }
}

fn to_text(v: &Value) -> String {
    scalar(v)
}

fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        _ => true,
    }
}

fn num(f: f64) -> Value {
    if f.fract() == 0.0 && f.abs() < 9e15 {
        // Whole numbers print without ".0", as JavaScript prints them.
        format!("{f:.0}")
            .parse::<i64>()
            .map_or(Value::Null, Value::from)
    } else {
        serde_json::Number::from_f64(f).map_or(Value::Null, Value::Number)
    }
}

impl Interp {
    fn response_body(&self) -> Vec<u8> {
        self.run
            .response
            .as_deref()
            .map(crate::subdomains::body_of)
            .unwrap_or_default()
    }

    fn headers_of(raw: &[u8]) -> Vec<(String, String)> {
        util::parse_http(raw).headers
    }

    fn expr(&mut self, p: &mut Parser) -> Res<V> {
        let left = self.cmp(p)?;
        if p.peek() == Some(&Tok::Op("&&")) || p.peek() == Some(&Tok::Op("||")) {
            let and = p.peek() == Some(&Tok::Op("&&"));
            p.i += 1;
            let right = self.expr(p)?;
            let (l, r) = (self.data(left)?, self.data(right)?);
            return Ok(V::Data(if and == truthy(&l) { r } else { l }));
        }
        if p.eat_p('?') {
            let cond = truthy(&self.data(left)?);
            let a = self.expr(p)?;
            p.expect_p(':')?;
            let b = self.expr(p)?;
            return Ok(if cond { a } else { b });
        }
        Ok(left)
    }

    fn cmp(&mut self, p: &mut Parser) -> Res<V> {
        let left = self.sum(p)?;
        let op = match p.peek() {
            Some(Tok::Op(o @ ("===" | "==" | "!==" | "!="))) => *o,
            _ => return Ok(left),
        };
        p.i += 1;
        let right = self.sum(p)?;
        let (l, r) = (self.data(left)?, self.data(right)?);
        let same = l == r || (op.len() == 2 && to_text(&l) == to_text(&r));
        Ok(V::Data(Value::Bool(same == op.starts_with('='))))
    }

    fn sum(&mut self, p: &mut Parser) -> Res<V> {
        let mut acc = self.postfix(p)?;
        while matches!(p.peek(), Some(Tok::P('+' | '-' | '*'))) {
            let Some(Tok::P(op)) = p.peek().cloned() else {
                break;
            };
            p.i += 1;
            let right = self.postfix(p)?;
            let (l, r) = (self.data(acc)?, self.data(right)?);
            acc = V::Data(match (op, &l, &r) {
                ('+', Value::Number(a), Value::Number(b)) => {
                    num(a.as_f64().unwrap_or(0.0) + b.as_f64().unwrap_or(0.0))
                }
                ('+', _, _) => Value::String(to_text(&l) + &to_text(&r)),
                (_, _, _) => {
                    let a = to_text(&l).parse::<f64>().unwrap_or(f64::NAN);
                    let b = to_text(&r).parse::<f64>().unwrap_or(f64::NAN);
                    num(if op == '-' { a - b } else { a * b })
                }
            });
        }
        Ok(acc)
    }

    fn data(&mut self, v: V) -> Res<Value> {
        match v {
            V::Data(d) => Ok(d),
            V::Obj(path) => match path.as_str() {
                "responseBody" => Ok(Value::String(
                    String::from_utf8_lossy(&self.response_body()).into_owned(),
                )),
                other => Err(format!("{other} is not a value").into()),
            },
            V::Expect(..) | V::RespExpect(_) => Ok(Value::Null),
        }
    }

    fn expect_prop(&mut self, val: Value, neg: bool, name: &str) -> Res<V> {
        if CHAIN_WORDS.contains(&name) {
            return Ok(V::Expect(val, neg));
        }
        let (pass, what) = match name {
            "not" => return Ok(V::Expect(val, !neg)),
            "true" => (val == Value::Bool(true), "true".to_string()),
            "false" => (val == Value::Bool(false), "false".to_string()),
            "null" | "undefined" => (val.is_null(), name.to_string()),
            "exist" | "exists" => (!val.is_null(), "to exist".to_string()),
            "ok" => (truthy(&val), "a truthy value".to_string()),
            "empty" => (
                match &val {
                    Value::String(s) => s.is_empty(),
                    Value::Array(a) => a.is_empty(),
                    Value::Object(o) => o.is_empty(),
                    Value::Null => true,
                    _ => false,
                },
                "empty".to_string(),
            ),
            "NaN" => (as_f64(&val).is_nan(), "NaN".to_string()),
            _ => return Err(format!("the assertion .{name} is not supported").into()),
        };
        if pass == neg {
            return Err(assert_err(neg, format!("{} to be {what}", show(&val))));
        }
        Ok(V::Expect(val, neg))
    }

    fn expect_call(&mut self, val: Value, neg: bool, name: &str, args: &[Value]) -> Res<V> {
        let arg = args.first().cloned().unwrap_or(Value::Null);
        let (pass, what) = match name {
            "eql" | "equal" | "equals" | "eq" => (val == arg, format!("to equal {}", show(&arg))),
            "include" | "includes" | "contain" | "contains" => {
                (includes(&val, &arg), format!("to include {}", show(&arg)))
            }
            "above" | "gt" | "greaterThan" => (
                as_f64(&val) > as_f64(&arg),
                format!("to be above {}", show(&arg)),
            ),
            "below" | "lt" | "lessThan" => (
                as_f64(&val) < as_f64(&arg),
                format!("to be below {}", show(&arg)),
            ),
            "least" | "gte" => (
                as_f64(&val) >= as_f64(&arg),
                format!("to be at least {}", show(&arg)),
            ),
            "most" | "lte" => (
                as_f64(&val) <= as_f64(&arg),
                format!("to be at most {}", show(&arg)),
            ),
            "oneOf" => (
                arg.as_array().is_some_and(|a| a.contains(&val)),
                format!("to be one of {}", show(&arg)),
            ),
            "property" => {
                let key = to_text(&arg);
                let got = val.get(&key);
                let pass = match args.get(1) {
                    Some(want) => got == Some(want),
                    None => got.is_some(),
                };
                (pass, format!("to have property {key}"))
            }
            "a" | "an" => {
                let want = to_text(&arg).to_ascii_lowercase();
                (type_name(&val) == want, format!("to be a {want}"))
            }
            "lengthOf" | "length" => {
                let n = match &val {
                    Value::String(s) => s.chars().count(),
                    Value::Array(a) => a.len(),
                    Value::Object(o) => o.len(),
                    _ => 0,
                };
                (
                    serde_json::Number::from(n).as_f64() == Some(as_f64(&arg)),
                    format!("to have length {}", show(&arg)),
                )
            }
            "match" => {
                let pattern = to_text(&arg);
                let pattern = pattern.trim_start_matches('/');
                let pattern = pattern.rsplit_once('/').map_or(pattern, |(p, _)| p);
                let re = regex::Regex::new(pattern)
                    .map_err(|e| ScriptErr(format!("bad pattern: {e}")))?;
                (re.is_match(&to_text(&val)), format!("to match {pattern}"))
            }
            _ => return Err(format!("the assertion .{name}() is not supported").into()),
        };
        if pass == neg {
            return Err(assert_err(neg, format!("{} {what}", show(&val))));
        }
        Ok(V::Expect(val, neg))
    }

    fn resp_prop(&mut self, neg: bool, name: &str) -> Res<V> {
        if CHAIN_WORDS.contains(&name) {
            return Ok(V::RespExpect(neg));
        }
        let code = self.status();
        let (pass, what) = match name {
            "not" => return Ok(V::RespExpect(!neg)),
            "ok" | "success" => ((200..300).contains(&code), "a 2xx status"),
            "error" => (code >= 400, "an error status"),
            "clientError" => ((400..500).contains(&code), "a 4xx status"),
            "serverError" => (code >= 500, "a 5xx status"),
            "info" => ((100..200).contains(&code), "a 1xx status"),
            "redirection" => ((300..400).contains(&code), "a 3xx status"),
            "badRequest" => (code == 400, "status 400"),
            "unauthorized" => (code == 401, "status 401"),
            "forbidden" => (code == 403, "status 403"),
            "notFound" => (code == 404, "status 404"),
            "rateLimited" => (code == 429, "status 429"),
            "json" => (
                serde_json::from_slice::<Value>(&self.response_body()).is_ok(),
                "a JSON body",
            ),
            _ => {
                return Err(format!("the assertion pm.response.to.{name} is not supported").into());
            }
        };
        if pass == neg {
            return Err(assert_err(
                neg,
                format!("the response ({code}) to be {what}"),
            ));
        }
        Ok(V::RespExpect(neg))
    }

    fn resp_call(&mut self, neg: bool, name: &str, args: &[Value]) -> Res<V> {
        let arg = args.first().cloned().unwrap_or(Value::Null);
        let code = self.status();
        let resp = self.run.response.as_deref().unwrap_or_default().to_vec();
        let (pass, what) = match name {
            "status" => match &arg {
                Value::Number(_) => (
                    as_f64(&arg) == f64::from(code),
                    format!("status {}", show(&arg)),
                ),
                other => {
                    let first = util::parse_http(&resp).first;
                    let reason = first.splitn(3, ' ').nth(2).unwrap_or("").to_string();
                    (
                        reason.eq_ignore_ascii_case(&to_text(other)),
                        format!("status {}", show(other)),
                    )
                }
            },
            "header" => {
                let got = util::get_header(&util::parse_http(&resp).headers, &to_text(&arg));
                let pass = match args.get(1) {
                    Some(want) => got.as_deref() == Some(to_text(want).as_str()),
                    None => got.is_some(),
                };
                (pass, format!("header {}", show(&arg)))
            }
            "body" => {
                let body = String::from_utf8_lossy(&self.response_body()).into_owned();
                let pass = if arg.is_null() {
                    !body.is_empty()
                } else {
                    body == to_text(&arg)
                };
                (pass, "the body".to_string())
            }
            "jsonBody" => {
                let doc = serde_json::from_slice::<Value>(&self.response_body()).ok();
                let pass = match (&doc, args.first()) {
                    (None, _) => false,
                    (Some(_), None) => true,
                    (Some(d), Some(Value::String(path))) => {
                        let found = path.split('.').try_fold(d, |cur, k| match cur {
                            Value::Array(a) => k.parse::<usize>().ok().and_then(|i| a.get(i)),
                            _ => cur.get(k),
                        });
                        match args.get(1) {
                            Some(want) => found == Some(want),
                            None => found.is_some(),
                        }
                    }
                    (Some(d), Some(want)) => includes(d, want),
                };
                (pass, format!("a JSON body with {}", show(&arg)))
            }
            _ => {
                return Err(
                    format!("the assertion pm.response.to.{name}() is not supported").into(),
                );
            }
        };
        if pass == neg {
            return Err(assert_err(
                neg,
                format!("the response ({code}) to have {what}"),
            ));
        }
        Ok(V::RespExpect(neg))
    }

    fn args(&mut self, p: &mut Parser) -> Res<Vec<Value>> {
        let mut out = Vec::new();
        if p.eat_p(')') {
            return Ok(out);
        }
        loop {
            let v = self.expr(p)?;
            out.push(self.data(v)?);
            if p.eat_p(')') {
                return Ok(out);
            }
            p.expect_p(',')?;
        }
    }

    fn primary(&mut self, p: &mut Parser) -> Res<V> {
        let tok = p.peek().cloned().ok_or("unexpected end")?;
        p.i += 1;
        Ok(match tok {
            Tok::Str(s) => V::Data(Value::String(s)),
            Tok::Num(n) => V::Data(num(n)),
            Tok::Template(s) => V::Data(Value::String(self.template(&s)?)),
            Tok::P('(') => {
                let v = self.expr(p)?;
                p.expect_p(')')?;
                v
            }
            Tok::P('!') => {
                let v = self.postfix(p)?;
                V::Data(Value::Bool(!truthy(&self.data(v)?)))
            }
            Tok::P('-') => {
                let v = self.postfix(p)?;
                let d = self.data(v)?;
                V::Data(num(-to_text(&d).parse::<f64>().unwrap_or(f64::NAN)))
            }
            Tok::P('[') => {
                let mut items = Vec::new();
                while !p.eat_p(']') {
                    let v = self.expr(p)?;
                    items.push(self.data(v)?);
                    p.eat_p(',');
                }
                V::Data(Value::Array(items))
            }
            Tok::P('{') => {
                let mut map = Map::new();
                while !p.eat_p('}') {
                    let key = match p.peek().cloned() {
                        Some(Tok::Ident(k) | Tok::Str(k)) => k,
                        _ => return Err("expected an object key".into()),
                    };
                    p.i += 1;
                    p.expect_p(':')?;
                    let v = self.expr(p)?;
                    map.insert(key, self.data(v)?);
                    p.eat_p(',');
                }
                V::Data(Value::Object(map))
            }
            Tok::Ident(id) => match id.as_str() {
                "true" => V::Data(Value::Bool(true)),
                "false" => V::Data(Value::Bool(false)),
                "null" | "undefined" => V::Data(Value::Null),
                "new" => {
                    let Some(Tok::Ident(class)) = p.peek().cloned() else {
                        return Err("expected a class after new".into());
                    };
                    p.i += 1;
                    p.expect_p('(')?;
                    let args = self.args(p)?;
                    match class.as_str() {
                        "Date" if args.is_empty() => V::Obj("new Date".into()),
                        _ => return Err(format!("new {class} is not supported").into()),
                    }
                }
                "responseBody" => V::Obj("responseBody".into()),
                "responseCode" => V::Data(serde_json::json!({ "code": self.status() })),
                "function" => return Err("functions are not supported".into()),
                other if p.peek() == Some(&Tok::P('(')) && !self.locals.contains_key(other) => {
                    p.i += 1;
                    let args = self.args(p)?;
                    V::Data(
                        self.bare_call(other, &args)
                            .ok_or_else(|| format!("{other}() is not defined"))?,
                    )
                }
                other => {
                    if let Some(v) = self.locals.get(other) {
                        V::Data(v.clone())
                    } else if OBJECTS.contains(&other) {
                        V::Obj(other.to_string())
                    } else {
                        return Err(format!("{other} is not defined").into());
                    }
                }
            },
            other => return Err(format!("unexpected {other:?}").into()),
        })
    }

    fn status(&self) -> u16 {
        self.run
            .response
            .as_deref()
            .and_then(|r| {
                util::parse_http(r)
                    .first
                    .split_whitespace()
                    .nth(1)
                    .and_then(|s| s.parse().ok())
            })
            .unwrap_or(0)
    }

    fn template(&mut self, s: &str) -> Res<String> {
        let mut out = String::new();
        let mut rest = s;
        while let Some(i) = rest.find("${") {
            out.push_str(&rest[..i]);
            let after = &rest[i + 2..];
            let j = after.find('}').ok_or("unterminated ${ in a template")?;
            let toks = lex(&after[..j])?;
            let mut p = Parser { t: &toks, i: 0 };
            let v = self.expr(&mut p)?;
            out.push_str(&to_text(&self.data(v)?));
            rest = &after[j + 1..];
        }
        out.push_str(rest);
        Ok(out)
    }

    fn postfix(&mut self, p: &mut Parser) -> Res<V> {
        let mut v = self.primary(p)?;
        loop {
            if p.eat_p('.') {
                let Some(Tok::Ident(name)) = p.peek().cloned() else {
                    return Err("expected a name after '.'".into());
                };
                p.i += 1;
                if p.eat_p('(') {
                    let args = self.args(p)?;
                    v = self.call(v, &name, args)?;
                } else {
                    v = self.prop(v, &name)?;
                }
            } else if p.eat_p('[') {
                let key = self.expr(p)?;
                let key = self.data(key)?;
                p.expect_p(']')?;
                let d = self.data(v)?;
                v = V::Data(match (&d, &key) {
                    (Value::Array(a), Value::Number(n)) => n
                        .as_u64()
                        .and_then(|i| a.get(usize::try_from(i).ok()?))
                        .cloned()
                        .unwrap_or(Value::Null),
                    _ => d.get(to_text(&key)).cloned().unwrap_or(Value::Null),
                });
            } else {
                return Ok(v);
            }
        }
    }

    fn prop(&mut self, v: V, name: &str) -> Res<V> {
        match v {
            V::Expect(val, neg) => self.expect_prop(val, neg, name),
            V::RespExpect(neg) => self.resp_prop(neg, name),
            V::Obj(path) if path == "pm.response" && name == "to" => Ok(V::RespExpect(false)),
            V::Obj(path) => {
                let full = format!("{path}.{name}");
                if OBJECTS.contains(&full.as_str()) {
                    return Ok(V::Obj(full));
                }
                Ok(V::Data(match full.as_str() {
                    "pm.response.code" => Value::from(self.status()),
                    "pm.response.status" => {
                        let first = self
                            .run
                            .response
                            .as_deref()
                            .map(|r| util::parse_http(r).first)
                            .unwrap_or_default();
                        Value::String(first.splitn(3, ' ').nth(2).unwrap_or("").to_string())
                    }
                    "pm.response.responseSize" => Value::from(self.response_body().len()),
                    "pm.request.method" | "pm.request.url" => {
                        let first = util::parse_http(&self.run.request).first;
                        let mut it = first.split_whitespace();
                        let m = it.next().unwrap_or("").to_string();
                        Value::String(if name == "method" {
                            m
                        } else {
                            it.next().unwrap_or("").to_string()
                        })
                    }
                    "pm.request.body" => {
                        let raw = self.run.request.clone();
                        let at = util::find_head_end(&raw).unwrap_or(raw.len());
                        Value::String(String::from_utf8_lossy(&raw[at..]).into_owned())
                    }
                    "responseBody.length" => Value::from(self.response_body().len()),
                    _ => return Err(format!("{full} is not supported").into()),
                }))
            }
            V::Data(d) => Ok(V::Data(match (name, &d) {
                ("length", Value::String(s)) => Value::from(s.chars().count()),
                ("length", Value::Array(a)) => Value::from(a.len()),
                _ => d.get(name).cloned().unwrap_or(Value::Null),
            })),
        }
    }

    fn arg(args: &[Value], i: usize) -> String {
        args.get(i).map(to_text).unwrap_or_default()
    }

    fn call(&mut self, v: V, name: &str, args: Vec<Value>) -> Res<V> {
        let path = match v {
            V::Expect(val, neg) => return self.expect_call(val, neg, name, &args),
            V::RespExpect(neg) => return self.resp_call(neg, name, &args),
            V::Obj(path) if path == "pm" && name == "expect" => {
                return Ok(V::Expect(
                    args.into_iter().next().unwrap_or(Value::Null),
                    false,
                ));
            }
            V::Obj(path) => path,
            V::Data(d) => {
                return Ok(V::Data(match name {
                    "toString" => Value::String(to_text(&d)),
                    "trim" => Value::String(to_text(&d).trim().to_string()),
                    "toUpperCase" => Value::String(to_text(&d).to_uppercase()),
                    "toLowerCase" => Value::String(to_text(&d).to_lowercase()),
                    "includes" => Value::Bool(match &d {
                        Value::Array(a) => a.contains(args.first().unwrap_or(&Value::Null)),
                        _ => to_text(&d).contains(&Self::arg(&args, 0)),
                    }),
                    "split" => Value::Array(
                        to_text(&d)
                            .split(&Self::arg(&args, 0))
                            .map(|s| Value::String(s.to_string()))
                            .collect(),
                    ),
                    "replace" => Value::String(to_text(&d).replacen(
                        &Self::arg(&args, 0),
                        &Self::arg(&args, 1),
                        1,
                    )),
                    _ => return Err(format!("the method {name}() is not supported").into()),
                }));
            }
        };
        let full = format!("{path}.{name}");
        if let Some(scope) = SCOPES.iter().find(|s| **s == path) {
            let _ = scope;
            return Ok(V::Data(match name {
                "get" => self
                    .run
                    .vars
                    .get(&Self::arg(&args, 0))
                    .map_or(Value::Null, |s| Value::String(s.to_string())),
                "set" => {
                    self.run.act(Effect::SetVar {
                        name: Self::arg(&args, 0),
                        value: Self::arg(&args, 1),
                    });
                    Value::Null
                }
                "unset" => {
                    self.run.act(Effect::UnsetVar {
                        name: Self::arg(&args, 0),
                    });
                    Value::Null
                }
                "has" => Value::Bool(self.run.vars.get(&Self::arg(&args, 0)).is_some()),
                "replaceIn" => Value::String(resolve(&Self::arg(&args, 0), &self.run.vars)),
                _ => return Err(format!("{full}() is not supported").into()),
            }));
        }
        Ok(V::Data(match full.as_str() {
            "postman.setEnvironmentVariable" | "postman.setGlobalVariable" => {
                self.run.act(Effect::SetVar {
                    name: Self::arg(&args, 0),
                    value: Self::arg(&args, 1),
                });
                Value::Null
            }
            "postman.getEnvironmentVariable" | "postman.getGlobalVariable" => self
                .run
                .vars
                .get(&Self::arg(&args, 0))
                .map_or(Value::Null, |s| Value::String(s.to_string())),
            "postman.clearEnvironmentVariable" | "postman.clearGlobalVariable" => {
                self.run.act(Effect::UnsetVar {
                    name: Self::arg(&args, 0),
                });
                Value::Null
            }
            "pm.response.json" => {
                if self.run.response.is_none() {
                    return Err("pm.response is only there after the request".into());
                }
                serde_json::from_slice(&self.response_body())
                    .map_err(|e| format!("the response is not JSON: {e}"))?
            }
            "pm.response.text" => {
                Value::String(String::from_utf8_lossy(&self.response_body()).into_owned())
            }
            "pm.response.headers.get" => {
                let want = Self::arg(&args, 0);
                let hs = Self::headers_of(self.run.response.as_deref().unwrap_or_default());
                util::get_header(&hs, &want).map_or(Value::Null, Value::String)
            }
            "pm.response.headers.has" => {
                let hs = Self::headers_of(self.run.response.as_deref().unwrap_or_default());
                Value::Bool(util::get_header(&hs, &Self::arg(&args, 0)).is_some())
            }
            "pm.request.headers.get" => {
                let hs = Self::headers_of(&self.run.request);
                util::get_header(&hs, &Self::arg(&args, 0)).map_or(Value::Null, Value::String)
            }
            "pm.request.headers.add" | "pm.request.headers.upsert" | "pm.request.addHeader" => {
                let (k, val) = match args.first() {
                    Some(Value::Object(o)) => (
                        o.get("key").map(to_text).unwrap_or_default(),
                        o.get("value").map(to_text).unwrap_or_default(),
                    ),
                    Some(Value::String(s)) if args.len() == 1 => {
                        let (k, v) = s.split_once(':').unwrap_or((s, ""));
                        (k.trim().to_string(), v.trim().to_string())
                    }
                    _ => (Self::arg(&args, 0), Self::arg(&args, 1)),
                };
                if self.run.response.is_some() {
                    return Err("the request can only be changed before it is sent".into());
                }
                if !k.is_empty() {
                    self.run.act(Effect::SetHeader {
                        name: k,
                        value: val,
                    });
                }
                Value::Null
            }
            "pm.request.headers.remove" | "pm.request.removeHeader" => {
                if self.run.response.is_some() {
                    return Err("the request can only be changed before it is sent".into());
                }
                self.run.act(Effect::RemoveHeader {
                    name: Self::arg(&args, 0),
                });
                Value::Null
            }
            "JSON.parse" => serde_json::from_str(&Self::arg(&args, 0))
                .map_err(|e| format!("JSON.parse: {e}"))?,
            "JSON.stringify" => {
                Value::String(args.first().map(Value::to_string).unwrap_or_default())
            }
            "Date.now" => Value::from(util::now_millis()),
            "new Date.toISOString" | "new Date.toJSON" => Value::String(iso_now()),
            "new Date.getTime" | "new Date.valueOf" => Value::from(util::now_millis()),
            "Math.floor" | "Math.round" | "Math.ceil" => {
                let f = Self::arg(&args, 0).parse::<f64>().unwrap_or(f64::NAN);
                num(match name {
                    "floor" => f.floor(),
                    "ceil" => f.ceil(),
                    _ => f.round(),
                })
            }
            "Math.random" => num(f64::from(rand::random::<u32>()) / f64::from(u32::MAX)),
            "crypto.randomUUID" => Value::String(guid()),
            "console.log" | "console.info" | "console.warn" | "console.error" => Value::Null,
            _ => return Err(format!("{full}() is not supported").into()),
        }))
    }

    fn bare_call(&mut self, name: &str, args: &[Value]) -> Option<Value> {
        Some(match name {
            "btoa" => Value::String(util::b64_encode(Self::arg(args, 0).as_bytes())),
            "atob" => Value::String(
                String::from_utf8_lossy(&util::b64_decode(&Self::arg(args, 0)).unwrap_or_default())
                    .into_owned(),
            ),
            "encodeURIComponent" => Value::String(util::encode_url_param(&Self::arg(args, 0))),
            "decodeURIComponent" => Value::String(util::url_decode(&Self::arg(args, 0))),
            "String" => Value::String(Self::arg(args, 0)),
            "Number" | "parseInt" | "parseFloat" => {
                let f = Self::arg(args, 0).trim().parse::<f64>().unwrap_or(f64::NAN);
                num(if name == "parseInt" { f.trunc() } else { f })
            }
            _ => return None,
        })
    }

    fn statement(&mut self, s: &str) -> Res<()> {
        let toks = lex(s)?;
        // `name(...)` for the global functions.
        let mut p = Parser { t: &toks, i: 0 };
        let decl =
            matches!(p.peek(), Some(Tok::Ident(k)) if k == "const" || k == "let" || k == "var");
        if decl {
            p.i += 1;
            let Some(Tok::Ident(name)) = p.peek().cloned() else {
                return Err("expected a name".into());
            };
            p.i += 1;
            p.expect_p('=')?;
            let v = self.value_expr(&mut p)?;
            self.locals.insert(name, v);
        } else if let (Some(Tok::Ident(name)), Some(Tok::P('='))) = (toks.first(), toks.get(1)) {
            if !self.locals.contains_key(name) {
                return Err(format!("{name} is not defined").into());
            }
            let name = name.clone();
            p.i = 2;
            let v = self.value_expr(&mut p)?;
            self.locals.insert(name, v);
        } else {
            self.value_expr(&mut p)?;
        }
        if p.i < toks.len() {
            return Err(format!("unexpected {:?}", toks[p.i]).into());
        }
        Ok(())
    }

    /// An expression whose value is wanted (a built-in object is none).
    fn value_expr(&mut self, p: &mut Parser) -> Res<Value> {
        let v = self.expr(p)?;
        self.data(v).or_else(|e| {
            if e.0.ends_with("is not a value") {
                Ok(Value::Null)
            } else {
                Err(e)
            }
        })
    }
}

/// Run a script in Postman's `pm` dialect, with a note for each statement
/// that was skipped (not understood, or failed).
///
/// Understood, one statement per line or `;`:
/// - `const|let|var name = expr` and `name = expr`;
/// - `pm.environment|variables|collectionVariables|globals .get/.set/
///   .unset/.has/.replaceIn`, and the old `postman.setEnvironmentVariable`
///   family;
/// - `pm.response.json()` with `.field`, `["field"]` and `[0]` after it,
///   `.text()`, `.code`, `.status`, `.headers.get(name)`;
///   `responseBody` and `JSON.parse(responseBody)`;
/// - `pm.request.headers.add/upsert({key, value})`, `.remove(name)`,
///   `.get(name)`, `pm.request.method`, `.url`, `.body`;
/// - strings, template strings with `${...}`, numbers, `+`, `-`, `*`,
///   `===`, `!==`, `&&`, `||`, `? :`;
/// - `btoa`, `atob`, `encodeURIComponent`, `decodeURIComponent`,
///   `JSON.stringify`, `Date.now()`, `new Date().toISOString()`,
///   `Math.floor/round/ceil/random`, `crypto.randomUUID()`, `String`,
///   `Number`, `parseInt`, `parseFloat`, and `.toString()`, `.trim()`,
///   `.split()`, `.replace()`, `.includes()`, `.length`.
///
/// Not run: `pm.test`/`pm.expect` (assertions; noted once),
/// `pm.sendRequest`, `if`/loops, functions, `require`.
fn run_script(src: &str, input: ScriptInput) -> ScriptOutcome {
    let mut it = Interp {
        run: ScriptRun {
            vars: input.vars,
            request: input.request,
            response: input.response.map(|answer| answer.raw),
            effects: Vec::new(),
            tests: Vec::new(),
        },
        locals: BTreeMap::new(),
    };
    let mut notes = Vec::new();
    for s in statements(src) {
        if s == "}" || s == "{" || s.starts_with("});") || s == "})" {
            continue;
        }
        if let Some((name, body)) = split_test(&s) {
            let mut outcome = TestOutcome::Passed;
            for st in statements(&body) {
                if let Err(why) = it.statement(&st) {
                    outcome = if why.0.starts_with("AssertionError") {
                        TestOutcome::Failed(why.0)
                    } else {
                        TestOutcome::NotRun(why.0)
                    };
                    break;
                }
            }
            it.run.tests.push((name, outcome));
            continue;
        }
        if s.starts_with("pm.test") || s.starts_with("tests[") {
            it.run.tests.push((
                s.chars().take(40).collect(),
                TestOutcome::NotRun("not understood".into()),
            ));
            continue;
        }
        if let Err(why) = it.statement(&s) {
            if why.0.starts_with("AssertionError") {
                it.run
                    .tests
                    .push((s.chars().take(60).collect(), TestOutcome::Failed(why.0)));
            } else {
                let short: String = s.chars().take(80).collect();
                notes.push(format!("skipped `{short}`: {why}"));
            }
        }
    }
    ScriptOutcome {
        effects: it.run.effects,
        tests: it.run.tests,
        notes,
        ..ScriptOutcome::default()
    }
}

/// The interpreter as an engine. It has no loops, so it keeps no time.
pub(super) struct Legacy;

impl ScriptEngine for Legacy {
    fn run(&self, script: &str, input: ScriptInput, _: &mut dyn ScriptPort) -> ScriptOutcome {
        run_script(script, input)
    }
}

/// `pm.test("name", function () { body })` (or an arrow function): the
/// name and the body.
fn split_test(s: &str) -> Option<(String, String)> {
    let rest = s.strip_prefix("pm.test")?.trim_start().strip_prefix('(')?;
    let toks = lex(rest.split_once(',')?.0).ok()?;
    let name = match toks.as_slice() {
        [Tok::Str(n)] | [Tok::Template(n)] => n.clone(),
        _ => return None,
    };
    let open = s.find('{')?;
    let close = s.rfind('}')?;
    (close > open).then(|| (name, s[open + 1..close].to_string()))
}
