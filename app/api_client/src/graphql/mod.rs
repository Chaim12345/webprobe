//! GraphQL schema to operations (NX-16) and the GraphQL carried by one
//! message (NX-17, in [`message`] and [`format`]).
//!
//! The schema is read from an introspection answer, as a response or as the
//! JSON file a tester saved, or from a file in the schema definition
//! language ([`sdl`]): the `schema.graphql` of a repository or a leaked
//! bundle is often at hand when introspection is turned off.

use std::collections::{BTreeMap, HashMap};

use serde_json::{Map, Value, json};
use webprobe_session::history::Which;
use webprobe_support::util;

use crate::api_client::{self, Body, Collection, Folder, Item, SavedRequest};
use crate::net::{HistEntry, ScopeRules, Shared};
use crate::scan::INTROSPECTION_QUERY;

pub mod attacks;
#[cfg(any(test, feature = "test-support"))]
pub mod fixture_tests;
pub mod format;
pub mod message;
mod sdl;
#[cfg(test)]
mod tests;

/// Selection sets go this many levels down unless the caller says otherwise.
pub const DEFAULT_DEPTH: usize = 3;
/// The deepest a caller may ask for.
pub const MAX_DEPTH: usize = 6;
/// Fields one operation may select: depth alone does not bound a wide schema.
const FIELD_BUDGET: usize = 400;
/// Values the variables of one operation may hold: generated schemas (Hasura,
/// PostGraphile) have filter types that refer to each other in every field.
const VALUE_BUDGET: usize = 400;
/// The largest schema document read.
pub const SCHEMA_MAX_BYTES: usize = 32 << 20;

/// Why a schema could not be read or a request could not be made.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum GraphqlError {
    #[error("the schema is not JSON: {0}")]
    NotJson(String),
    #[error("the schema file cannot be read at line {line}, column {column}: {problem}")]
    Sdl {
        line: usize,
        column: usize,
        problem: String,
    },
    #[error("the file defines no type: it is not a schema")]
    NoTypes,
    #[error("{operation} has no argument {argument}")]
    NoArgument { operation: String, argument: String },
    #[error("\"{value}\" is not a value of type {type_text}")]
    BatchValue { value: String, type_text: String },
    #[error("no field of the Query type leads to {0}: a query cannot follow this cycle")]
    CycleUnreachable(String),
    #[error("an alias batch needs at least one value")]
    BatchEmpty,
    #[error("a subscription cannot be batched under aliases: it has one field")]
    BatchSubscription,
    #[error(
        "the connection_init payload is not a JSON object, such as {{\"Authorization\": \"Bearer ...\"}}"
    )]
    InitPayload,
    #[error(
        "the schema has no Query, Mutation or Subscription type and no schema block that names one"
    )]
    NoRoots,
    #[error(
        "there is no __schema here: it is not an introspection answer (introspection may be turned off)"
    )]
    NoSchema,
    #[error("the schema has no such operation named {0}")]
    NoOperation(String),
    #[error("{0:?} is not an http:// or https:// URL")]
    BadUrl(String),
    #[error("{0} is out of scope")]
    OutOfScope(String),
    #[error("the introspection query got no response: {0}")]
    Send(String),
    #[error("the variables are not JSON: {0}")]
    VariablesNotJson(String),
    #[error("the message no longer carries GraphQL there")]
    NoCarrier,
    #[error("a batch keeps at least one operation")]
    LastOperation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperationKind {
    Query,
    Mutation,
    Subscription,
}

impl OperationKind {
    /// The GraphQL keyword, which is also how a list shows it.
    pub fn keyword(self) -> &'static str {
        match self {
            OperationKind::Query => "query",
            OperationKind::Mutation => "mutation",
            OperationKind::Subscription => "subscription",
        }
    }

    /// Every kind, in the order a list shows them.
    pub const ALL: [OperationKind; 3] = [
        OperationKind::Query,
        OperationKind::Mutation,
        OperationKind::Subscription,
    ];

    pub fn parse(word: &str) -> Option<Self> {
        match word {
            "query" => Some(OperationKind::Query),
            "mutation" => Some(OperationKind::Mutation),
            "subscription" => Some(OperationKind::Subscription),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum TypeRef {
    Named(String),
    List(Box<TypeRef>),
    NonNull(Box<TypeRef>),
}

impl TypeRef {
    fn named(&self) -> &str {
        match self {
            TypeRef::Named(n) => n,
            TypeRef::List(t) | TypeRef::NonNull(t) => t.named(),
        }
    }

    fn written(&self) -> String {
        match self {
            TypeRef::Named(n) => n.clone(),
            TypeRef::List(t) => format!("[{}]", t.written()),
            TypeRef::NonNull(t) => format!("{}!", t.written()),
        }
    }

    fn parse(v: &Value, depth: usize) -> Option<TypeRef> {
        if depth > 12 {
            return None;
        }
        let inner = || TypeRef::parse(v.get("ofType")?, depth + 1).map(Box::new);
        match v.get("kind").and_then(Value::as_str) {
            Some("NON_NULL") => inner().map(TypeRef::NonNull),
            Some("LIST") => inner().map(TypeRef::List),
            _ => v
                .get("name")
                .and_then(Value::as_str)
                .filter(|n| is_name(n))
                .map(|n| TypeRef::Named(n.to_string())),
        }
    }
}

/// A GraphQL name. Names from a server end up in documents, so anything else
/// is dropped.
fn is_name(s: &str) -> bool {
    let mut bytes = s.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

#[derive(Clone, Debug)]
struct Arg {
    name: String,
    ty: TypeRef,
    has_default: bool,
}

impl Arg {
    fn required(&self) -> bool {
        matches!(self.ty, TypeRef::NonNull(_)) && !self.has_default
    }
}

#[derive(Clone, Debug)]
struct Field {
    name: String,
    args: Vec<Arg>,
    ty: TypeRef,
}

#[derive(Clone, Debug, Default)]
struct TypeDef {
    kind: String,
    fields: Vec<Field>,
    inputs: Vec<Arg>,
    values: Vec<String>,
    possible: Vec<String>,
}

impl TypeDef {
    /// Whether a field of this type needs a selection set.
    fn composite(&self) -> bool {
        matches!(self.kind.as_str(), "OBJECT" | "INTERFACE" | "UNION")
    }
}

/// What a schema says, as far as making requests needs it.
#[derive(Clone, Debug, Default)]
pub struct Schema {
    types: BTreeMap<String, TypeDef>,
    query: Option<String>,
    mutation: Option<String>,
    subscription: Option<String>,
}

/// An argument of an operation as a list shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperationArg {
    pub name: String,
    /// As a document writes it, `[ID!]!`.
    pub type_text: String,
    pub required: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Operation {
    pub kind: OperationKind,
    pub name: String,
    pub args: Vec<OperationArg>,
    pub returns: String,
}

impl Operation {
    /// `id: ID!, limit: Int`.
    pub fn args_text(&self) -> String {
        self.args
            .iter()
            .map(|a| format!("{}: {}", a.name, a.type_text))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// One operation written out: the document and its placeholder variables.
#[derive(Clone, Debug, PartialEq)]
pub struct Built {
    pub kind: OperationKind,
    pub name: String,
    pub query: String,
    pub variables: Value,
}

fn list<'a>(v: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> {
    v.get(key).and_then(Value::as_array).into_iter().flatten()
}

fn name_of(v: &Value) -> Option<String> {
    v.get("name")
        .and_then(Value::as_str)
        .filter(|n| is_name(n))
        .map(str::to_string)
}

fn args_of(v: &Value, key: &str) -> Vec<Arg> {
    list(v, key)
        .filter_map(|a| {
            Some(Arg {
                name: name_of(a)?,
                ty: TypeRef::parse(a.get("type")?, 0)?,
                has_default: a.get("defaultValue").is_some_and(|d| !d.is_null()),
            })
        })
        .collect()
}

impl Schema {
    /// From an introspection answer's JSON: `{"data":{"__schema":...}}` or
    /// `{"__schema":...}`.
    pub fn from_json(body: &[u8]) -> Result<Schema, GraphqlError> {
        let body = body.strip_prefix(&b"\xef\xbb\xbf"[..]).unwrap_or(body);
        let doc: Value =
            serde_json::from_slice(body).map_err(|e| GraphqlError::NotJson(e.to_string()))?;
        let schema = doc
            .pointer("/data/__schema")
            .or_else(|| doc.get("__schema"))
            .ok_or(GraphqlError::NoSchema)?;
        let mut types = BTreeMap::new();
        for t in list(schema, "types") {
            let Some(name) = name_of(t) else {
                continue;
            };
            let fields = list(t, "fields")
                .filter_map(|f| {
                    Some(Field {
                        name: name_of(f)?,
                        args: args_of(f, "args"),
                        ty: TypeRef::parse(f.get("type")?, 0)?,
                    })
                })
                .collect();
            types.insert(
                name,
                TypeDef {
                    kind: t
                        .get("kind")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    fields,
                    inputs: args_of(t, "inputFields"),
                    values: list(t, "enumValues").filter_map(name_of).collect(),
                    possible: list(t, "possibleTypes").filter_map(name_of).collect(),
                },
            );
        }
        let root = |key: &str| schema.get(key).and_then(name_of);
        let out = Schema {
            query: root("queryType"),
            mutation: root("mutationType"),
            subscription: root("subscriptionType"),
            types,
        };
        let no_root = out.query.is_none() && out.mutation.is_none() && out.subscription.is_none();
        if out.types.is_empty() || no_root {
            return Err(GraphqlError::NoSchema);
        }
        Ok(out)
    }

    /// From a file in the schema definition language.
    pub fn from_sdl(text: &[u8]) -> Result<Schema, GraphqlError> {
        sdl::parse(text)
    }

    /// From a schema as text: an introspection answer's JSON, or the schema
    /// definition language. JSON starts with a bracket, and no schema file
    /// does.
    pub fn from_text(text: &[u8]) -> Result<Schema, GraphqlError> {
        let start = text.strip_prefix(&b"\xef\xbb\xbf"[..]).unwrap_or(text);
        match start.iter().find(|b| !b.is_ascii_whitespace()) {
            Some(b'{' | b'[') => Schema::from_json(text),
            _ => Schema::from_sdl(text),
        }
    }

    /// From an HTTP response carrying an introspection answer, or a schema
    /// file a server gives out.
    pub fn from_response(resp: &[u8]) -> Result<Schema, GraphqlError> {
        Schema::from_text(&api_client::decoded_body(resp))
    }

    /// From what a file holds: the JSON, a schema in the definition
    /// language, or a saved response.
    pub fn from_document(bytes: &[u8]) -> Result<Schema, GraphqlError> {
        if bytes.starts_with(b"HTTP/") {
            Schema::from_response(bytes)
        } else {
            Schema::from_text(bytes)
        }
    }

    fn root_fields(&self, kind: OperationKind) -> &[Field] {
        let root = match kind {
            OperationKind::Query => &self.query,
            OperationKind::Mutation => &self.mutation,
            OperationKind::Subscription => &self.subscription,
        };
        root.as_ref()
            .and_then(|n| self.types.get(n))
            .map_or(&[], |t| t.fields.as_slice())
    }

    /// Queries, then mutations, then subscriptions, each in the schema's
    /// order.
    pub fn operations(&self) -> Vec<Operation> {
        OperationKind::ALL
            .into_iter()
            .flat_map(|kind| {
                self.root_fields(kind).iter().map(move |f| Operation {
                    kind,
                    name: f.name.clone(),
                    args: f
                        .args
                        .iter()
                        .map(|a| OperationArg {
                            name: a.name.clone(),
                            type_text: a.ty.written(),
                            required: a.required(),
                        })
                        .collect(),
                    returns: f.ty.written(),
                })
            })
            .collect()
    }

    /// The document and placeholder variables of one operation, its
    /// selection sets `depth` levels deep with cycles cut.
    pub fn build(
        &self,
        kind: OperationKind,
        name: &str,
        depth: usize,
    ) -> Result<Built, GraphqlError> {
        let field = self
            .root_fields(kind)
            .iter()
            .find(|f| f.name == name)
            .ok_or_else(|| GraphqlError::NoOperation(name.to_string()))?;
        let depth = depth.clamp(1, MAX_DEPTH);
        let mut declared = String::new();
        let mut passed = String::new();
        let mut variables = Map::new();
        let mut budget = VALUE_BUDGET;
        for (i, a) in field.args.iter().enumerate() {
            let comma = if i == 0 { "" } else { ", " };
            declared.push_str(&format!("{comma}${}: {}", a.name, a.ty.written()));
            passed.push_str(&format!("{comma}{}: ${}", a.name, a.name));
            let mut stack = Vec::new();
            variables.insert(
                a.name.clone(),
                self.placeholder(&a.ty, &mut stack, &mut budget),
            );
        }
        let wrap = |s: &str| {
            if s.is_empty() {
                String::new()
            } else {
                format!("({s})")
            }
        };
        let mut query = format!(
            "{} {name}{} {{\n  {name}{}",
            kind.keyword(),
            wrap(&declared),
            wrap(&passed)
        );
        let returned = field.ty.named();
        if self.types.get(returned).is_some_and(TypeDef::composite) {
            let mut budget = FIELD_BUDGET;
            let mut stack = vec![returned.to_string()];
            self.select(returned, depth, &mut stack, &mut budget, 1, &mut query);
        }
        query.push_str("\n}");
        Ok(Built {
            kind,
            name: name.to_string(),
            query,
            variables: Value::Object(variables),
        })
    }

    /// A value of the right type. An input object has every field it needs
    /// and, when it is an argument itself, its optional ones that hold plain
    /// values, for the tester to edit. Optional objects inside it are left
    /// out: a filter type may have hundreds, each with as many again.
    fn placeholder(&self, ty: &TypeRef, stack: &mut Vec<String>, budget: &mut usize) -> Value {
        *budget = budget.saturating_sub(1);
        match ty {
            TypeRef::NonNull(inner) => self.placeholder(inner, stack, budget),
            TypeRef::List(inner) => {
                let item = self.placeholder(inner, stack, budget);
                if item.is_null() {
                    json!([])
                } else {
                    json!([item])
                }
            }
            TypeRef::Named(name) => match name.as_str() {
                "Int" => json!(1),
                "Float" => json!(1.5),
                "Boolean" => json!(false),
                "ID" => json!("1"),
                "String" => json!("string"),
                _ => {
                    let Some(def) = self.types.get(name) else {
                        return json!("string");
                    };
                    match def.kind.as_str() {
                        "ENUM" => def.values.first().map_or(Value::Null, |v| json!(v)),
                        "INPUT_OBJECT" => {
                            if stack.len() >= MAX_DEPTH || stack.contains(name) {
                                return Value::Null;
                            }
                            let plain = |i: &Arg| {
                                stack.is_empty()
                                    && self
                                        .types
                                        .get(i.ty.named())
                                        .is_none_or(|t| t.kind != "INPUT_OBJECT")
                            };
                            let wanted: Vec<&Arg> = def
                                .inputs
                                .iter()
                                .filter(|i| i.required() || plain(i))
                                .collect();
                            stack.push(name.clone());
                            let mut fields = Map::new();
                            for i in wanted {
                                if *budget == 0 && !i.required() {
                                    continue;
                                }
                                let value = self.placeholder(&i.ty, stack, budget);
                                fields.insert(i.name.clone(), value);
                            }
                            stack.pop();
                            Value::Object(fields)
                        }
                        _ => json!("string"),
                    }
                }
            },
        }
    }

    /// Append ` { ... }` for `type_name`. `level` is the indentation of the
    /// field that owns the set; `depth` how many levels may still open.
    fn select(
        &self,
        type_name: &str,
        depth: usize,
        stack: &mut Vec<String>,
        budget: &mut usize,
        level: usize,
        out: &mut String,
    ) {
        let pad = "  ".repeat(level + 1);
        out.push_str(" {");
        let start = out.len();
        let Some(def) = self.types.get(type_name) else {
            return;
        };
        // Fields of two fragments may not share a response name with
        // different types: the later one is given an alias.
        let mut seen: HashMap<&str, String> = HashMap::new();
        self.fields(def, None, depth, stack, budget, level + 1, &mut seen, out);
        for possible in &def.possible {
            let Some(inner) = self.types.get(possible) else {
                continue;
            };
            if stack.contains(possible) || *budget == 0 {
                continue;
            }
            let mark = out.len();
            out.push_str(&format!("\n{pad}... on {possible} {{"));
            let opened = out.len();
            stack.push(possible.clone());
            self.fields(
                inner,
                Some((possible, def)),
                depth,
                stack,
                budget,
                level + 2,
                &mut seen,
                out,
            );
            stack.pop();
            if out.len() == opened {
                out.truncate(mark);
            } else {
                out.push_str(&format!("\n{pad}}}"));
            }
        }
        // A union selects nothing of its own, and the tester wants to know
        // which member came back.
        if def.kind != "OBJECT" || out.len() == start {
            out.push_str(&format!("\n{pad}__typename"));
        }
        out.push_str(&format!("\n{}}}", "  ".repeat(level)));
    }

    /// The field lines of `def`; inside a fragment (`of`), only those the
    /// abstract type does not already select.
    #[expect(
        clippy::too_many_arguments,
        reason = "the state of one selection walk; a struct would only move the list"
    )]
    fn fields<'s>(
        &'s self,
        def: &'s TypeDef,
        of: Option<(&str, &TypeDef)>,
        depth: usize,
        stack: &mut Vec<String>,
        budget: &mut usize,
        level: usize,
        seen: &mut HashMap<&'s str, String>,
        out: &mut String,
    ) {
        let pad = "  ".repeat(level);
        for f in &def.fields {
            if *budget == 0 {
                return;
            }
            // A nested required argument would need a variable of its own.
            if f.args.iter().any(Arg::required)
                || f.name.starts_with("__")
                || of.is_some_and(|(_, base)| base.fields.iter().any(|b| b.name == f.name))
            {
                continue;
            }
            let named = f.ty.named();
            let composite = self.types.get(named).is_some_and(TypeDef::composite);
            if composite && (depth <= 1 || stack.iter().any(|s| s == named)) {
                continue;
            }
            let written = f.ty.written();
            let alias = match (seen.get(f.name.as_str()), of) {
                (Some(t), Some((owner, _))) if *t != written => format!("{owner}_{}: ", f.name),
                _ => String::new(),
            };
            if alias.is_empty() {
                seen.insert(&f.name, written);
            }
            *budget -= 1;
            out.push_str(&format!("\n{pad}{alias}{}", f.name));
            if composite {
                stack.push(named.to_string());
                self.select(named, depth - 1, stack, budget, level, out);
                stack.pop();
            }
        }
    }
}

/// A WebSocket protocol that carries subscriptions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WsProtocol {
    /// `graphql-transport-ws`, the protocol of the graphql-ws library.
    TransportWs,
    /// `graphql-ws`, the older protocol of subscriptions-transport-ws.
    LegacyWs,
}

impl WsProtocol {
    pub const ALL: [WsProtocol; 2] = [WsProtocol::TransportWs, WsProtocol::LegacyWs];

    /// What the handshake names in `Sec-WebSocket-Protocol`.
    pub fn subprotocol(self) -> &'static str {
        match self {
            WsProtocol::TransportWs => "graphql-transport-ws",
            WsProtocol::LegacyWs => "graphql-ws",
        }
    }
}

/// What to do about a message the server sent on a subscription's
/// WebSocket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WsStep {
    /// The connection is accepted: the operation can be sent now.
    Start,
    /// Send this text back (the answer to a ping).
    Answer(String),
    /// Nothing to send: an event, a keep-alive, an error, or text that is
    /// not a message of the protocol.
    Nothing,
}

impl WsProtocol {
    /// The step a message from the server calls for.
    ///
    /// Both protocols accept a connection with `connection_ack`. A
    /// `graphql-transport-ws` server may send `ping` at any time and closes
    /// a connection that does not answer with `pong`; the keep-alive of
    /// `graphql-ws` (`ka`) wants no answer.
    pub fn step(self, message: &[u8]) -> WsStep {
        let kind = serde_json::from_slice::<Value>(message)
            .ok()
            .and_then(|m| m.get("type")?.as_str().map(str::to_string));
        match (self, kind.as_deref()) {
            (_, Some("connection_ack")) => WsStep::Start,
            (WsProtocol::TransportWs, Some("ping")) => {
                WsStep::Answer(json!({"type": "pong"}).to_string())
            }
            _ => WsStep::Nothing,
        }
    }
}

impl Built {
    /// The two text messages that start this operation over a WebSocket:
    /// the connection's first message, then the operation. A server answers
    /// a subscription with a message for each event. Queries and mutations
    /// travel the same way.
    pub fn websocket_messages(&self, protocol: WsProtocol) -> [String; 2] {
        self.websocket_messages_with(protocol, &json!({}))
    }

    /// [`websocket_messages`](Self::websocket_messages) with a payload for
    /// the connection's first message. Many servers take the session there
    /// (a token, as `{"Authorization": "Bearer ..."}` or whatever the
    /// server reads) and not from a header of the upgrade.
    pub fn websocket_messages_with(&self, protocol: WsProtocol, init: &Value) -> [String; 2] {
        let start = match protocol {
            WsProtocol::TransportWs => "subscribe",
            WsProtocol::LegacyWs => "start",
        };
        [
            json!({"type": "connection_init", "payload": init}).to_string(),
            json!({
                "id": "1",
                "type": start,
                "payload": {
                    "query": self.query,
                    "operationName": self.name,
                    "variables": self.variables,
                },
            })
            .to_string(),
        ]
    }
}

/// The payload of a subscription's `connection_init` as the user wrote it:
/// empty for none, else a JSON object (both protocols say "object").
pub fn init_payload(text: &str) -> Result<Value, GraphqlError> {
    if text.trim().is_empty() {
        return Ok(json!({}));
    }
    match serde_json::from_str::<Value>(text) {
        Ok(payload) if payload.is_object() => Ok(payload),
        _ => Err(GraphqlError::InitPayload),
    }
}

/// Where the built requests go, and the headers they carry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub https: bool,
    pub host: String,
    pub port: u16,
    /// Path and query of the request line.
    pub target: String,
    /// Without the ones that describe a body.
    pub headers: Vec<(String, String)>,
}

/// The query string without the three GraphQL parameters.
fn without_graphql_params(target: &str) -> String {
    let Some((path, query)) = target.split_once('?') else {
        return target.to_string();
    };
    let kept: Vec<&str> = query
        .split('&')
        .filter(|p| {
            let name = p.split_once('=').map_or(*p, |(n, _)| n);
            !matches!(name, "query" | "variables" | "operationName" | "")
        })
        .collect();
    if kept.is_empty() {
        path.to_string()
    } else {
        format!("{path}?{}", kept.join("&"))
    }
}

impl Endpoint {
    pub fn from_url(url: &str) -> Result<Endpoint, GraphqlError> {
        let bad = || GraphqlError::BadUrl(url.to_string());
        let url = url.trim();
        if !(url.starts_with("http://") || url.starts_with("https://"))
            || url.contains(char::is_whitespace)
        {
            return Err(bad());
        }
        let url = url.split('#').next().unwrap_or(url);
        let (origin, req) = crate::param_discovery::request_for_url(url).ok_or_else(bad)?;
        let (https, host, port, authority) =
            crate::discovery::parse_origin(&origin).ok_or_else(bad)?;
        let parts = util::parse_http(&req);
        Ok(Endpoint {
            https,
            host,
            port,
            target: parts.path,
            headers: vec![
                ("Host".into(), authority),
                ("User-Agent".into(), "Mozilla/5.0 (WebProbe)".into()),
                ("Accept".into(), "application/json".into()),
            ],
        })
    }

    /// The endpoint a captured request went to, with its headers (the session
    /// travels in them).
    pub fn from_request(raw: &[u8], https: bool, host: &str, port: u16) -> Endpoint {
        let parts = util::parse_http(raw);
        let mut target = parts.path.clone();
        if let Some((_, rest)) = target.split_once("://") {
            target = rest
                .find('/')
                .map_or_else(|| "/".to_string(), |i| rest[i..].to_string());
        }
        let mut headers: Vec<(String, String)> = parts
            .headers
            .into_iter()
            .filter(|(k, _)| {
                !k.starts_with(':')
                    && ![
                        "content-length",
                        "content-type",
                        "content-encoding",
                        "transfer-encoding",
                        "accept-encoding",
                        "expect",
                        "if-none-match",
                        "if-modified-since",
                    ]
                    .iter()
                    .any(|d| k.eq_ignore_ascii_case(d))
            })
            .collect();
        if util::get_header(&headers, "host").is_none() {
            headers.insert(0, ("Host".into(), host.to_string()));
        }
        Endpoint {
            https,
            host: host.to_string(),
            port,
            target: without_graphql_params(&target),
            headers,
        }
    }

    pub fn url(&self) -> String {
        let scheme = if self.https { "https" } else { "http" };
        let default = if self.https { 443 } else { 80 };
        let host = if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == default {
            format!("{scheme}://{host}{}", self.target)
        } else {
            format!("{scheme}://{host}:{}{}", self.port, self.target)
        }
    }

    /// The upgrade request that opens a WebSocket to this endpoint for
    /// `protocol` (RFC 6455, section 4.1): the endpoint's own headers, so
    /// the session's cookies and authorization go along, without those of
    /// an HTTP exchange, and a key of this connection's own.
    pub fn websocket_handshake(&self, protocol: WsProtocol) -> String {
        let mut head = format!("GET {} HTTP/1.1\r\n", self.target);
        let not_carried = |name: &str| {
            let name = name.to_ascii_lowercase();
            name.starts_with("sec-websocket-")
                || name.starts_with("content-")
                || ["connection", "upgrade", "accept", "accept-encoding", "te"]
                    .contains(&name.as_str())
        };
        for (k, v) in self.headers.iter().filter(|(k, _)| !not_carried(k)) {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        let key = util::b64_encode(&rand::random::<[u8; 16]>());
        head.push_str(&format!(
            "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Protocol: {}\r\n\r\n",
            protocol.subprotocol()
        ));
        head
    }

    /// A JSON POST of `body`.
    fn post(&self, body: &str) -> Vec<u8> {
        let mut head = format!("POST {} HTTP/1.1\r\n", self.target);
        for (k, v) in &self.headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ));
        head.into_bytes()
    }

    /// The request that sends `built`.
    pub fn request(&self, built: &Built) -> Vec<u8> {
        let name = Value::from(built.name.as_str());
        let query = Value::from(built.query.as_str());
        self.post(&format!(
            r#"{{"query":{query},"operationName":{name},"variables":{}}}"#,
            built.variables
        ))
    }

    pub fn introspection_request(&self) -> Vec<u8> {
        self.post(
            &json!({"query": INTROSPECTION_QUERY, "operationName": "IntrospectionQuery"})
                .to_string(),
        )
    }

    /// The history-shaped entry of `raw`, a request to this endpoint.
    pub fn entry(&self, raw: Vec<u8>) -> HistEntry {
        HistEntry {
            method: "POST".into(),
            host: self.host.clone(),
            port: self.port,
            https: self.https,
            path: self.target.clone(),
            req_raw: raw.into(),
            ts: util::now_secs(),
            ..Default::default()
        }
    }
}

/// Send the introspection query to `endpoint` through the engine's usual
/// path (upstream proxy, TLS settings, Logger), if `scope` allows it.
/// Returns the request and the response. Blocks: not for a UI thread.
pub fn fetch_introspection(
    shared: &Shared,
    scope: &ScopeRules,
    endpoint: &Endpoint,
) -> Result<(Vec<u8>, Vec<u8>), GraphqlError> {
    let url = endpoint.url();
    if !scope.in_scope_or_unscoped(&url) {
        return Err(GraphqlError::OutOfScope(url));
    }
    let request = endpoint.introspection_request();
    let up = {
        let _tool = crate::net::tool_scope("Target");
        crate::net::send_to(
            shared,
            &crate::net::SendContext::capture(),
            crate::net::SendTarget::new(&endpoint.host, endpoint.port, endpoint.https),
            &request,
            None,
        )
    };
    match up.resp {
        Some(resp) => Ok((request, resp)),
        None => Err(GraphqlError::Send(up.error.unwrap_or_default())),
    }
}

/// An API client collection of `built`, in a folder per kind, each request
/// with a GraphQL body.
pub fn collection(endpoint: &Endpoint, built: &[Built]) -> Collection {
    let folder = |kind: OperationKind, name: &str| {
        let items: Vec<Item> = built
            .iter()
            .filter(|b| b.kind == kind)
            .map(|b| {
                let mut r = SavedRequest::from_raw(
                    &endpoint.request(b),
                    endpoint.https,
                    &endpoint.host,
                    endpoint.port,
                );
                r.name = b.name.clone();
                r.body = Body::GraphQl {
                    operation_name: b.name.clone(),
                    query: b.query.clone(),
                    variables: serde_json::to_string_pretty(&b.variables)
                        .unwrap_or_else(|_| b.variables.to_string()),
                };
                // The fields are the request now.
                r.raw = None;
                Item::Request(Box::new(r))
            })
            .collect();
        (!items.is_empty()).then(|| {
            Item::Folder(Folder {
                name: name.into(),
                items,
                ..Default::default()
            })
        })
    };
    Collection {
        name: format!("GraphQL {}", endpoint.host),
        items: [
            folder(OperationKind::Query, "Queries"),
            folder(OperationKind::Mutation, "Mutations"),
            folder(OperationKind::Subscription, "Subscriptions"),
        ]
        .into_iter()
        .flatten()
        .collect(),
        ..Default::default()
    }
}

/// Add `built` to the site map, one item each. Not through
/// [`crate::ext_calls::site_map_add`], which holds one message per URL: here
/// every operation has the same URL. A request already there is left alone.
/// Returns how many were added.
pub fn add_to_site_map(shared: &Shared, endpoint: &Endpoint, built: &[Built]) -> usize {
    let mut wanted: Vec<_> = (built.iter())
        .map(|b| (endpoint.request(b), false))
        .collect();
    shared.crawl.items.walk(Which::All, |r| {
        let request = r.request();
        for (raw, held) in &mut wanted {
            *held = *held || request[..] == raw[..];
        }
        std::ops::ControlFlow::Continue(())
    });
    let mut added = 0;
    for (raw, held) in wanted {
        if held {
            continue;
        }
        let mut entry = endpoint.entry(raw);
        entry.id = shared
            .ids
            .next_crawl
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        shared.crawl.items.push(entry);
        added += 1;
    }
    added
}
