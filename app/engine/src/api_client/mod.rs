//! The API client's saved work (docs/specs/API-CLIENT-plan.md, phase 1):
//! collections of folders and requests, environments, and the project
//! section that holds them.
//!
//! Requests are kept structured, so they can be edited field by field.
//! [`SavedRequest::from_raw`] also keeps the exact bytes, and
//! [`SavedRequest::to_raw`] sends those for as long as the structured
//! fields still say the same: a tester's request is not rewritten behind
//! their back.

use crate::api_workbench::{ApiAuth, postman_auth};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use std::collections::BTreeMap;
use webprobe_support::util;

mod auth;
#[cfg(test)]
mod auth_tests;
mod codegen;
mod diff;
mod edit;
mod hand;
#[cfg(test)]
mod hand_tests;
mod import;
mod insomnia_v5;
mod live;
mod oauth;
mod openapi;
#[cfg(test)]
mod openapi_tests;
mod postman;
mod raw;
mod runner;
#[cfg(test)]
mod runner_tests;
mod send;
mod stream;
#[cfg(test)]
mod tests;

pub use auth::{
    AwsSigV4, Grant, HMAC_ALGORITHMS, HmacAuth, OAuth2, aws_sign, hide_collection_secrets,
    hmac_sign,
};
pub use codegen::{Language, generate, python_requests};
pub use diff::{Change, DiffEntry, diff_collections};
pub use edit::{apply_raw_edit, full_url, raw_template, set_url, variable_names};
pub use hand::{HandReport, HandSend, Kept, VarChange, send_by_hand};
pub use import::{ImportFormat, detect_format, from_raw_http, import_collection};
pub use live::{
    SessionVar, SessionVars, add_collection, current, mark, new_id, overlay_session, replace,
    revision, session_revision, session_variables, update,
};
pub use oauth::{OAuthError, SignIn, access_token, cached_token, forget_tokens, start_sign_in};
pub use openapi::import_openapi;
pub use postman::{export_postman, import_postman};
pub use raw::ReadFile;
pub use runner::{
    DataRow, Job, MAX_ITERATIONS, Reply, RunError, RunOptions, RunReport, RunRow, Scripting,
    Selected, TestLine, Totals, all_requests, find_collection, job_for, last_run, network_reply,
    parse_data, pick_environment, run_collection, run_is_going, run_request, run_revision,
    scope_refusal, script_hosts, scripts, select, stop_run,
};
pub use send::{
    Prepared, SendAuth, TOOL, active_environment, authorize, counts, export_note,
    export_without_secrets, find_environment, find_request, inherited_auth, prepare,
    rewrite_strings, secrets, send, send_with, variables, with_cached_auth,
};
pub use stream::{
    MAX_STREAM_MESSAGES, Outgoing, StreamError, StreamEvent, StreamKind, run_event_stream,
    run_websocket, stream_kind,
};
pub use webprobe_codec::codec::decoded_body;
/// What [`SignIn::wait`] takes to be cancelled by.
pub use webprobe_support::cancel::CancelToken;

/// Why a collection could not be imported or a request could not be built.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ApiClientError {
    #[error("the file is not JSON: {0}")]
    Json(String),
    #[error("not a Postman collection: {0}")]
    NotPostman(&'static str),
    #[error("not an OpenAPI or Swagger document: {0}")]
    NotOpenApi(&'static str),
    #[error("the file is neither JSON nor readable YAML: {0}")]
    Yaml(String),
    #[error("{0:?} is not an http:// or https:// URL (is a variable missing?)")]
    BadUrl(String),
    #[error("{0:?} is a file on disk, and reading it was not allowed here")]
    FileNotAllowed(String),
    #[error("the file {path:?} could not be read: {why}")]
    File { path: String, why: String },
    #[error("the GraphQL variables are not JSON: {0}")]
    GraphQlVariables(String),
    #[error("the request could not be authenticated: {0}")]
    Auth(String),
    #[error("not a {format} file: {why}")]
    Import { format: &'static str, why: String },
}

fn yes() -> bool {
    true
}

/// A query parameter, header, form pair, path variable or collection
/// variable.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Param {
    pub name: String,
    #[serde(default)]
    pub value: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub description: String,
    /// Written without `=` (`?debug`), which is not the same as an empty
    /// value to a server.
    #[serde(default)]
    pub no_value: bool,
}

impl Param {
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> Param {
        Param {
            name: name.into(),
            value: value.into(),
            enabled: true,
            description: String::new(),
            no_value: false,
        }
    }
}

/// What a multipart part carries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PartValue {
    Text(String),
    /// A path on disk, read when the request is built.
    File(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Part {
    pub name: String,
    pub value: PartValue,
    /// Empty: none for text, `application/octet-stream` for a file.
    #[serde(default)]
    pub content_type: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub description: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum Body {
    #[default]
    None,
    Raw {
        text: String,
        /// Used when no Content-Type header is set.
        #[serde(default)]
        content_type: String,
    },
    /// `application/x-www-form-urlencoded`; names and values are kept
    /// decoded and encoded when sent.
    Form {
        #[serde(default)]
        pairs: Vec<Param>,
    },
    Multipart {
        #[serde(default)]
        parts: Vec<Part>,
    },
    #[serde(rename = "graphql")]
    GraphQl {
        #[serde(default)]
        query: String,
        /// JSON text, which may hold `{{variables}}`.
        #[serde(default)]
        variables: String,
        /// Which operation of the document to run; empty: not sent.
        #[serde(default, skip_serializing_if = "String::is_empty")]
        operation_name: String,
    },
    BinaryFile {
        path: String,
    },
}

/// A saved request's, folder's or collection's auth.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Auth {
    /// Whatever the folder or collection above uses.
    #[default]
    Inherit,
    None,
    Bearer {
        token: String,
    },
    Basic {
        username: String,
        #[serde(default)]
        password: String,
    },
    ApiKey {
        name: String,
        value: String,
        #[serde(default)]
        in_query: bool,
    },
    /// Answered when the server asks (a 401 with a Digest challenge).
    Digest {
        username: String,
        #[serde(default)]
        password: String,
    },
    #[serde(rename = "aws_sigv4")]
    AwsSigV4(Box<AwsSigV4>),
    Hmac(Box<HmacAuth>),
    #[serde(rename = "oauth2")]
    OAuth2(Box<OAuth2>),
    /// #2025: signed like AWS Signature Version 4, by `crate::signing`.
    #[serde(rename = "oauth1")]
    OAuth1(Box<crate::signing::OAuth1>),
    Hawk(Box<crate::signing::Hawk>),
    #[serde(rename = "edgegrid")]
    EdgeGrid(Box<crate::signing::EdgeGrid>),
    /// A Postman auth this model has no fields for (JWT, OAuth 2.0,
    /// Digest...), kept as Postman wrote it so that nothing is lost.
    Other {
        postman: Value,
    },
}

impl Auth {
    /// The auth as the API workbench applies it; None for `Inherit`. A
    /// kind the workbench cannot apply becomes its `None`.
    pub fn to_api_auth(&self) -> Option<ApiAuth> {
        Some(match self {
            Auth::Inherit => return None,
            Auth::None => ApiAuth::None,
            Auth::Bearer { token } => ApiAuth::Bearer {
                token: token.clone(),
            },
            Auth::Basic { username, password } => ApiAuth::Basic {
                username: username.clone(),
                password: password.clone(),
            },
            Auth::ApiKey {
                name,
                value,
                in_query,
            } => ApiAuth::ApiKey {
                name: name.clone(),
                value: value.clone(),
                in_query: *in_query,
            },
            // Signed by the builder or answered on the send.
            Auth::Digest { .. }
            | Auth::AwsSigV4(_)
            | Auth::Hmac(_)
            | Auth::OAuth2(_)
            | Auth::OAuth1(_)
            | Auth::Hawk(_)
            | Auth::EdgeGrid(_) => ApiAuth::None,
            Auth::Other { postman } => postman_auth(postman),
        })
    }
}

/// Bytes as base64 text, so a saved file stays readable JSON.
mod base64_bytes {
    use super::{Deserialize, Deserializer, Serializer, util};

    pub fn serialize<S: Serializer>(v: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(bytes) => s.serialize_some(&util::b64_encode(bytes)),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        Option::<String>::deserialize(d)?
            .map(|text| util::b64_decode(&text).map_err(serde::de::Error::custom))
            .transpose()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedRequest {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// Empty only for a request that could not be structured: `raw` is
    /// then the request.
    #[serde(default)]
    pub method: String,
    /// As written, `{{variables}}` included, without the query string
    /// (`params` holds that).
    #[serde(default)]
    pub url: String,
    /// The query string, as written on the wire.
    #[serde(default)]
    pub params: Vec<Param>,
    /// Values for the `:name` segments of the URL's path.
    #[serde(default)]
    pub path_variables: Vec<Param>,
    #[serde(default)]
    pub headers: Vec<Param>,
    #[serde(default)]
    pub body: Body,
    #[serde(default)]
    pub auth: Auth,
    #[serde(default)]
    pub pre_request_script: String,
    #[serde(default)]
    pub post_response_script: String,
    /// Postman's saved example responses, kept as they were.
    #[serde(default)]
    pub examples: Vec<Value>,
    /// The messages of a WebSocket request (a `ws://` or `wss://` URL), sent
    /// in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub messages: Vec<String>,
    /// The exact bytes of a request that was imported raw.
    #[serde(default, with = "base64_bytes")]
    pub raw: Option<Vec<u8>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Folder {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub auth: Auth,
    #[serde(default)]
    pub pre_request_script: String,
    #[serde(default)]
    pub post_response_script: String,
    #[serde(default)]
    pub items: Vec<Item>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Item {
    Folder(Folder),
    /// Boxed: a request is far larger than a folder.
    Request(Box<SavedRequest>),
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Collection {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub variables: Vec<Param>,
    #[serde(default)]
    pub auth: Auth,
    #[serde(default)]
    pub pre_request_script: String,
    #[serde(default)]
    pub post_response_script: String,
    #[serde(default)]
    pub items: Vec<Item>,
    /// What the document this came from has and the collection has not, a
    /// line each. Names only: no line holds a value.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub import_notes: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvVariable {
    /// A variable switched off is kept but answers nothing.
    #[serde(default = "yes")]
    pub enabled: bool,
    pub name: String,
    #[serde(default)]
    pub value: String,
    /// Masked on screen, and saved only with `save_secrets`.
    #[serde(default)]
    pub secret: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Environment {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub variables: Vec<EnvVariable>,
    /// Write secret values into the project file too.
    #[serde(default)]
    pub save_secrets: bool,
}

impl Environment {
    /// The environment as a project file holds it.
    fn for_saving(&self) -> Environment {
        let mut out = self.clone();
        if !out.save_secrets {
            for v in out.variables.iter_mut().filter(|v| v.secret) {
                v.value.clear();
            }
        }
        out
    }
}

/// Secrets are dropped where the section is serialized, so that no save
/// path can forget to.
fn save_environments<S: Serializer>(envs: &[Environment], s: S) -> Result<S::Ok, S::Error> {
    s.collect_seq(envs.iter().map(Environment::for_saving))
}

/// The API client's section of a project file.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectApiClient {
    #[serde(default)]
    pub collections: Vec<Collection>,
    #[serde(default, serialize_with = "save_environments")]
    pub environments: Vec<Environment>,
    #[serde(default)]
    pub active_environment_id: Option<String>,
    /// How far each saved request has got in this project, by
    /// [`coverage_key`].
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub coverage: BTreeMap<String, Coverage>,
    /// Changes in open request tabs that were not saved to their requests.
    /// The live copy holds those the project was opened with; the desktop
    /// saves its own.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub drafts: Vec<Draft>,
}

/// A request as it was edited, not saved to its collection yet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Draft {
    pub collection: String,
    pub request: SavedRequest,
}

/// What has been done with a saved request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Coverage {
    #[serde(default)]
    pub sent: bool,
    /// Handed to the scanner.
    #[serde(default)]
    pub scanned: bool,
    /// Replayed by the authorization matrix.
    #[serde(default)]
    pub matrix: bool,
}

/// A step [`mark`] records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reached {
    Sent,
    Scanned,
    Matrix,
}

impl Coverage {
    /// Whether this changes anything. Scanning and the matrix send, too.
    fn reach(&mut self, what: Reached) -> bool {
        let before = *self;
        self.sent = true;
        match what {
            Reached::Sent => {}
            Reached::Scanned => self.scanned = true,
            Reached::Matrix => self.matrix = true,
        }
        *self != before
    }
}

/// A request's name in [`ProjectApiClient::coverage`].
pub fn coverage_key(collection: &str, request: &str) -> String {
    format!("{collection}/{request}")
}

impl ProjectApiClient {
    pub fn is_empty(&self) -> bool {
        *self == ProjectApiClient::default()
    }
}
