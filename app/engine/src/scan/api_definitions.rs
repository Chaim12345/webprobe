//! API definitions a crawl comes across (crawler.customization.
//! parse_api_definitions): each operation of an OpenAPI or Swagger document
//! becomes a request, sent once and audited like any other page. An API whose
//! endpoints no page links to is found this way, with the methods and bodies
//! its definition gives. So does each query and mutation of a GraphQL API
//! that answers the introspection query: they all share one address, and no
//! page links to one the site's own pages do not use.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use webprobe_support::diagnostics::{Field, Level};
use webprobe_support::ext::HttpService;
use webprobe_support::util;

use crate::net::{HistEntry, Shared};

/// An operation of a definition as a raw request.
pub struct Operation {
    /// "DELETE /pets/{id}".
    pub name: String,
    pub https: bool,
    pub raw: Vec<u8>,
    /// It changes or deletes data that is already there, so it waits for the
    /// user's word ([`crate::scan_config::ScanConfig::write_methods`]).
    pub changes_data: bool,
}

/// Read a definition (its text and the URL it came from): an OpenAPI or
/// Swagger document, or the answer to a GraphQL introspection query. The reader is above
/// the engine, with the API client, so it is registered at start-up.
pub type DefinitionReader = fn(&str, &str) -> Result<Vec<Operation>, Unreadable>;

/// Why a definition cannot be read.
#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct Unreadable(#[from] pub Box<dyn std::error::Error + Send + Sync>);

static READER: std::sync::OnceLock<DefinitionReader> = std::sync::OnceLock::new();

/// Register the reader of API definitions (app and headless startup).
pub fn register_definition_reader(reader: DefinitionReader) {
    let _ = READER.set(reader);
}

/// Whether a crawl sends `op`, whose method is `method`. PUT, PATCH and DELETE
/// change or delete what the path names.
fn sent_by_a_crawl(op: &Operation, method: &str, write_methods: bool) -> bool {
    match method {
        "GET" | "HEAD" | "OPTIONS" | "POST" => write_methods || !op.changes_data,
        "PUT" | "PATCH" | "DELETE" => write_methods,
        _ => false,
    }
}

/// A JSON request of a GraphQL `query` to `path` at `at`.
fn graphql_post(at: &HttpService, path: &str, query: &str) -> Vec<u8> {
    let body = serde_json::json!({ "query": query }).to_string();
    format!(
        "POST {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Mozilla/5.0\r\n\
         Accept: application/json\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        at.authority(),
        body.len()
    )
    .into_bytes()
}

/// The body of an answer.
fn body_of(e: &HistEntry) -> &[u8] {
    let resp = e.resp_raw.as_deref().unwrap_or_default();
    &resp[util::parse_http(resp).head_len.min(resp.len())..]
}

/// Whether `e` is an exchange with a GraphQL server.
fn is_graphql(e: &HistEntry) -> bool {
    super::graphql_query(&e.req_raw).is_some() && super::graphql_response_body(body_of(e)).is_some()
}

/// The definitions one run has read.
#[derive(Default)]
pub(super) struct Definitions {
    read: BTreeSet<String>,
    sent: BTreeSet<String>,
    /// The locations of operations the caller gave the scan, audited already.
    given: BTreeSet<String>,
    /// The origins asked for a GraphQL API in the usual places.
    asked: BTreeSet<String>,
}

impl Definitions {
    pub(super) fn knowing(given: BTreeSet<String>) -> Self {
        Self {
            given,
            ..Self::default()
        }
    }

    /// Send the operations of each definition among `items`, which the crawl
    /// from `start` brought, and return them as items. What the run has
    /// `audited` is not sent again.
    pub(super) fn items(
        &mut self,
        shared: &Arc<Shared>,
        start: &str,
        items: &[HistEntry],
        audited: &BTreeSet<String>,
    ) -> Vec<HistEntry> {
        let mut out = Vec::new();
        let (limits, write_methods) = {
            let config = crate::scan_config::run_config(shared);
            let config = config.lock();
            (config.crawl.clone(), config.write_methods)
        };
        let Some(reader) = READER.get().filter(|_| limits.api_definitions) else {
            return out;
        };
        let scope = crate::crawl::CrawlScope::of(shared, start);
        let run = Run {
            shared,
            reader: *reader,
            limits,
            write_methods,
            scope,
            audited,
        };
        for e in items {
            let Some(text) = (e.resp_raw.as_ref())
                .and_then(|resp| webprobe_analysis::burp_checks::openapi_definition(resp))
            else {
                continue;
            };
            let at = HttpService::new(&e.host, e.port, e.https);
            let url = format!("{}{}", at.origin(), e.path);
            if self.read.insert(url.clone()) {
                self.send_operations(&run, &at, &url, &text, &mut out);
            }
        }
        self.graphql(&run, start, items, &mut out);
        run.scope.report();
        out
    }

    /// Ask the GraphQL servers among `items`, and the usual places at `start`,
    /// for their schema, and send its operations. A server that keeps its
    /// schema to itself gives one item, for the checks of the server itself.
    fn graphql(&mut self, run: &Run, start: &str, items: &[HistEntry], out: &mut Vec<HistEntry>) {
        let mut places: Vec<(HttpService, String)> = (items.iter())
            .filter(|e| is_graphql(e))
            .map(|e| {
                let path = e.path.split('?').next().unwrap_or("/").to_string();
                (HttpService::new(&e.host, e.port, e.https), path)
            })
            .collect();
        let known = places.len();
        if let Some(at) = service_of(start).filter(|at| self.asked.insert(at.origin())) {
            let usual = super::GRAPHQL_PATHS.map(|path| (at.clone(), path.to_string()));
            places.extend(usual);
        }
        for (i, (at, path)) in places.into_iter().enumerate() {
            let url = format!("{}{path}", at.origin());
            if run.over() || !run.scope.follows(&url) || !self.read.insert(url.clone()) {
                continue;
            }
            let ask = |query: &str| {
                crate::crawl::fetch_operation(
                    run.shared,
                    at.secure,
                    &graphql_post(&at, &path, query),
                )
                .ok()
            };
            let Some(answer) = ask(super::INTROSPECTION_QUERY) else {
                continue;
            };
            // As for OpenAPI: a server that does not answer is not asked in
            // every place.
            if i >= known && answer.resp_raw.is_none() {
                break;
            }
            let Some(said) = super::graphql_response_body(body_of(&answer)) else {
                continue;
            };
            let schema = (said.get("data")).is_some_and(|d| d.pointer("/__schema/types").is_some());
            if schema {
                let text = String::from_utf8_lossy(body_of(&answer)).into_owned();
                self.send_operations(run, &at, &url, &text, out);
            } else if i >= known {
                out.extend(ask("query{__typename}"));
            }
        }
    }

    /// Send the operations of the definition `text` found at `url`.
    fn send_operations(
        &mut self,
        run: &Run,
        at: &HttpService,
        url: &str,
        text: &str,
        out: &mut Vec<HistEntry>,
    ) {
        let shared = run.shared;
        let mut operations = match (run.reader)(text, url) {
            Ok(operations) => operations,
            Err(why) => {
                shared.log(&format!("API definition {url} was not read: {why}"));
                return;
            }
        };
        // What a DELETE removes, the others need.
        operations.sort_by_key(|op| op.changes_data || op.raw.starts_with(b"DELETE "));
        let before = out.len();
        let (mut by_hand, mut elsewhere) = (Vec::new(), 0u64);
        for op in &operations {
            if run.over() || self.sent.len() >= run.limits.max_locations {
                break;
            }
            let Some((method, target, service)) = parts(op) else {
                continue;
            };
            if !sent_by_a_crawl(op, &method, run.write_methods) {
                by_hand.push(op.name.as_str());
                continue;
            }
            // Another host is another target, unless the scope has it.
            let url = format!("{}{target}", service.origin());
            let own = service.same_host(at) && service.port == at.port;
            let named = || {
                let scope = shared.scope.lock();
                scope.narrows() && scope.in_scope(&url)
            };
            if !(own || named()) || !run.scope.follows(&url) {
                elsewhere += 1;
                continue;
            }
            let location = super::item_location(&HistEntry {
                method,
                https: service.secure,
                host: service.host,
                port: service.port,
                path: target,
                req_raw: op.raw.clone().into(),
                ..Default::default()
            });
            if run.audited.contains(&location)
                || self.given.contains(&location)
                || !self.sent.insert(location)
            {
                continue;
            }
            if let Ok(item) = crate::crawl::fetch_operation(shared, op.https, &op.raw) {
                out.push(item);
            }
        }
        shared.event(
            Level::Info,
            "crawl.api_definition.read",
            "An API definition was read, and its operations were requested",
            &[
                Field::Count("operations", operations.len() as u64),
                Field::Count("requested", (out.len() - before) as u64),
                Field::Count("left_out", by_hand.len() as u64),
                Field::Count("other_hosts", elsewhere),
            ],
        );
        if !by_hand.is_empty() {
            shared.log(&format!(
                "API definition {url}: not requested, since they can change or delete data: {}. \
                 To have scans send them, turn on \"Send PUT, PATCH and DELETE requests\" in the \
                 scan configuration (scan --write-methods).",
                by_hand.join(", ")
            ));
        }
    }
}

/// What reading definitions needs of the run.
struct Run<'a> {
    shared: &'a Arc<Shared>,
    reader: DefinitionReader,
    limits: crate::scan_config::CrawlLimits,
    write_methods: bool,
    scope: crate::crawl::CrawlScope,
    audited: &'a BTreeSet<String>,
}

impl Run<'_> {
    /// The run was stopped, or its time to crawl is over.
    fn over(&self) -> bool {
        self.shared.scan.run().stop.load(Ordering::SeqCst)
            || (self.limits.deadline).is_some_and(|d| std::time::Instant::now() >= d)
    }
}

/// The service a start URL names.
fn service_of(url: &str) -> Option<HttpService> {
    let origin = crate::crawl::origin_of(url)?;
    let (https, rest) = match origin.split_once("://")? {
        ("https", rest) => (true, rest),
        (_, rest) => (false, rest),
    };
    let (host, port) = crate::net::split_h_p(rest, if https { 443 } else { 80 });
    Some(HttpService::new(&host, port, https))
}

/// The method, the target and the service of an operation.
fn parts(op: &Operation) -> Option<(String, String, HttpService)> {
    let p = util::parse_http(&op.raw);
    let mut first = p.first.split_whitespace();
    let (method, target) = (first.next()?, first.next()?);
    let authority = util::get_header(&p.headers, "host")?;
    let (host, port) = crate::net::split_h_p(&authority, if op.https { 443 } else { 80 });
    let service = HttpService::new(&host, port, op.https);
    Some((method.to_string(), target.to_string(), service))
}
