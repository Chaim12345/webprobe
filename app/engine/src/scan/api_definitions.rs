//! API definitions a crawl comes across (crawler.customization.
//! parse_api_definitions): each operation of an OpenAPI or Swagger document
//! becomes a request, sent once and audited like any other page. An API whose
//! endpoints no page links to is found this way, with the methods and bodies
//! its definition gives.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use webprobe_support::diagnostics::{Field, Level};
use webprobe_support::util;

use crate::net::{HistEntry, Shared};

/// An operation of a definition as a raw request.
pub struct Operation {
    /// "DELETE /pets/{id}".
    pub name: String,
    pub https: bool,
    pub raw: Vec<u8>,
}

/// Read a definition (its text and the URL it came from). The reader is above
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

/// Whether a crawl sends `method`. PUT, PATCH and DELETE change or delete what
/// the path names, so they wait for the user's word
/// ([`crate::scan_config::ScanConfig::write_methods`]).
fn sent_by_a_crawl(method: &str, write_methods: bool) -> bool {
    match method {
        "GET" | "HEAD" | "OPTIONS" | "POST" => true,
        "PUT" | "PATCH" | "DELETE" => write_methods,
        _ => false,
    }
}

/// The definitions one run has read.
#[derive(Default)]
pub(super) struct Definitions {
    read: BTreeSet<String>,
    sent: BTreeSet<String>,
}

impl Definitions {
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
        for e in items {
            let Some(text) = (e.resp_raw.as_ref())
                .and_then(|resp| webprobe_analysis::burp_checks::openapi_definition(resp))
            else {
                continue;
            };
            let at = webprobe_support::ext::HttpService::new(&e.host, e.port, e.https);
            let url = format!("{}{}", at.origin(), e.path);
            if !self.read.insert(url.clone()) {
                continue;
            }
            let mut operations = match reader(&text, &url) {
                Ok(operations) => operations,
                Err(why) => {
                    shared.log(&format!("API definition {url} was not read: {why}"));
                    continue;
                }
            };
            // What a DELETE removes, the others need.
            operations.sort_by_key(|op| op.raw.starts_with(b"DELETE "));
            let before = out.len();
            let (mut by_hand, mut elsewhere) = (Vec::new(), 0u64);
            for op in &operations {
                if shared.scan.run().stop.load(Ordering::SeqCst)
                    || limits
                        .deadline
                        .is_some_and(|d| std::time::Instant::now() >= d)
                    || self.sent.len() >= limits.max_locations
                {
                    break;
                }
                let Some((method, target, service)) = parts(op) else {
                    continue;
                };
                if !sent_by_a_crawl(&method, write_methods) {
                    by_hand.push(op.name.as_str());
                    continue;
                }
                // Another host is another target, unless the scope has it.
                let url = format!("{}{target}", service.origin());
                let own = service.same_host(&at) && service.port == at.port;
                let named = || {
                    let scope = shared.scope.lock();
                    scope.narrows() && scope.in_scope(&url)
                };
                if !(own || named()) || !scope.follows(&url) {
                    elsewhere += 1;
                    continue;
                }
                let location = crate::crawl::location_id(
                    &method,
                    service.secure,
                    &service.host,
                    service.port,
                    &target,
                );
                if audited.contains(&location) || !self.sent.insert(location) {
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
                     To have scans send PUT, PATCH and DELETE, turn on \"Send PUT, PATCH and DELETE \
                     requests\" in the scan configuration (scan --write-methods).",
                    by_hand.join(", ")
                ));
            }
        }
        scope.report();
        out
    }
}

/// The method, the target and the service of an operation.
fn parts(op: &Operation) -> Option<(String, String, webprobe_support::ext::HttpService)> {
    let p = util::parse_http(&op.raw);
    let mut first = p.first.split_whitespace();
    let (method, target) = (first.next()?, first.next()?);
    let authority = util::get_header(&p.headers, "host")?;
    let (host, port) = crate::net::split_h_p(&authority, if op.https { 443 } else { 80 });
    let service = webprobe_support::ext::HttpService::new(&host, port, op.https);
    Some((method.to_string(), target.to_string(), service))
}
