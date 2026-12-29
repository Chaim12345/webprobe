//! NX-11: mining the JavaScript that passes by, for secrets, source maps,
//! npm package names, cloud storage and API addresses, subdomains and
//! endpoints. Passive: nothing is requested, neither a source map nor a
//! package registry. Each script is read up to [`MAX_SCRIPT`] bytes and
//! each check stops looking after [`BUDGET`]. The issue names are
//! WebProbe's own, so they are listed with "WebProbe extra checks" on.

use std::cell::OnceCell;
use std::collections::BTreeSet;
use std::hash::{Hash, Hasher};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use regex::Regex;

use super::passive_checks::{PassiveCtx, page_url};
use super::*;
use crate::js_recon;

/// Most bytes of one response that are mined.
pub const MAX_SCRIPT: usize = 2 * 1024 * 1024;
/// Most time one check spends on one response.
const BUDGET: Duration = Duration::from_millis(250);
/// Most entries one issue lists.
const MAX_LISTED: usize = 100;

/// When the time for one response is over. The patterns are prepared first:
/// that is done once, and on a busy machine it can take longer than
/// [`BUDGET`], which would leave the first script unread.
fn after_preparing(patterns: &[&LazyLock<Regex>]) -> Instant {
    for pattern in patterns {
        LazyLock::force(pattern);
    }
    Instant::now() + BUDGET
}

pub const CH_JS_SECRETS: CheckDef = CheckDef {
    id: "passive.js-secrets",
    name: "Secret in script",
    sev: "medium",
    confidence: "Firm",
};
pub const CH_JS_SOURCE_MAP: CheckDef = CheckDef {
    id: "passive.js-source-map",
    name: "Source map referenced by script",
    sev: "info",
    confidence: "Certain",
};
pub const CH_JS_NPM_PACKAGES: CheckDef = CheckDef {
    id: "passive.js-npm-packages",
    name: "npm packages named in script",
    sev: "info",
    confidence: "Tentative",
};
pub const CH_JS_CLOUD_URLS: CheckDef = CheckDef {
    id: "passive.js-cloud-urls",
    name: "Cloud storage and API addresses in script",
    sev: "info",
    confidence: "Firm",
};
pub const CH_JS_SUBDOMAINS: CheckDef = CheckDef {
    id: "passive.js-subdomains",
    name: "Subdomains named in script",
    sev: "info",
    confidence: "Firm",
};
pub const CH_JS_ENDPOINTS: CheckDef = CheckDef {
    id: "passive.js-endpoints",
    name: "Endpoints named in script",
    sev: "info",
    confidence: "Tentative",
};

/// Whether `id` is one of the checks of this module.
pub fn is_mining_check(id: &str) -> bool {
    id.starts_with("passive.js-")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// A script response.
    File,
    /// The inline scripts of a page.
    Inline,
    /// A source map, read as its JSON text.
    SourceMap,
}

/// The script of one response.
pub struct Script {
    kind: Kind,
    text: String,
    /// The exchange with every secret masked, shared by the checks.
    evidence: OnceCell<ScanEvidence>,
}

fn script<'c>(cx: &'c PassiveCtx<'_>) -> Option<&'c Script> {
    cx.script.get_or_init(|| read_script(cx)).as_ref()
}

/// The bytes of the response that are mined: the head and the first
/// [`MAX_SCRIPT`] bytes of the body.
fn mined<'a>(cx: &PassiveCtx<'a>) -> &'a [u8] {
    let resp = cx.resp;
    &resp[..resp.len().min(cx.p.head_len.saturating_add(MAX_SCRIPT))]
}

fn read_script(cx: &PassiveCtx) -> Option<Script> {
    if cx.binary || !cx.ok_status {
        return None;
    }
    let seen = mined(cx);
    let body = String::from_utf8_lossy(&seen[cx.p.head_len.min(seen.len())..]);
    let ct = cx.ct.to_ascii_lowercase();
    let path = cx.e.path.split(['?', '#']).next().unwrap_or("");
    let path = path.to_ascii_lowercase();
    let html = ct.contains("html");
    let (kind, text) = if path.ends_with(".map") && is_source_map(&body) {
        (Kind::SourceMap, body.into_owned())
    } else if html {
        (Kind::Inline, inline_scripts(&body))
    } else if ct.contains("javascript")
        || ct.contains("ecmascript")
        || [".js", ".mjs", ".cjs"].iter().any(|x| path.ends_with(x))
    {
        (Kind::File, body.into_owned())
    } else {
        return None;
    };
    (!text.is_empty()).then(|| Script {
        kind,
        text,
        evidence: OnceCell::new(),
    })
}

fn is_source_map(body: &str) -> bool {
    body.trim_start().starts_with('{')
        && body.contains("\"version\"")
        && body.contains("\"sources\"")
}

fn inline_scripts(html: &str) -> String {
    static RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?is)<script\b([^>]*)>(.*?)</script").expect("inline script pattern")
    });
    let mut out = String::new();
    for c in RE.captures_iter(html) {
        if c[1].to_ascii_lowercase().contains("src=") || c[2].trim().is_empty() {
            continue;
        }
        out.push_str(&c[2]);
        out.push_str("\n;\n");
    }
    out
}

// ---------------------------------------------------------------- secrets

struct Found<'a> {
    kind: &'static str,
    value: &'a str,
}

/// The secrets of `text`. A private key is the material after its opening
/// line; an opening line alone (a PEM parser names it) is not one.
fn find_secrets(text: &str, budget: Option<Duration>) -> Vec<Found<'_>> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for hit in js_recon::secret_hits(text, budget) {
        let value = if hit.kind == "Private key" {
            let after = &text[hit.start + hit.value.len()..];
            let mut end = after.len().min(16 * 1024);
            while !after.is_char_boundary(end) {
                end -= 1;
            }
            let block = &after[..end];
            let key = block.find("-----END").map_or(block, |i| &block[..i]).trim();
            if key.len() < 40 {
                continue;
            }
            key
        } else {
            hit.value
        };
        if seen.insert(value) {
            out.push(Found {
                kind: hit.kind,
                value,
            });
        }
    }
    out
}

/// `raw` with every occurrence of each of `values` starred out, keeping the
/// ends [`js_recon::mask`] shows and the length of all.
fn redact(raw: &[u8], values: &BTreeSet<&str>) -> Vec<u8> {
    let mut out = raw.to_vec();
    for value in values {
        let v = value.as_bytes();
        let keep = js_recon::shown_ends(v.len());
        let mut from = 0;
        while let Some(at) = find(raw, v, from) {
            out[at + keep..at + v.len() - keep].fill(b'*');
            from = at + v.len();
        }
    }
    out
}

fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    let first = *needle.first()?;
    let mut at = from;
    while at + needle.len() <= hay.len() {
        at += hay[at..].iter().position(|&b| b == first)?;
        if hay[at..].starts_with(needle) {
            return Some(at);
        }
        at += 1;
    }
    None
}

/// The evidence of every issue of this module: the exchange with the
/// secrets of both messages masked.
fn evidence(cx: &PassiveCtx, s: &Script) -> ScanEvidence {
    s.evidence
        .get_or_init(|| {
            let response = String::from_utf8_lossy(mined(cx));
            let request = String::from_utf8_lossy(&cx.e.req_raw);
            let values: BTreeSet<&str> = [s.text.as_str(), &response, &request]
                .into_iter()
                .flat_map(|t| find_secrets(t, None))
                .map(|f| f.value)
                .collect();
            ScanEvidence::new(
                &redact(&cx.e.req_raw, &values),
                Some(&redact(mined(cx), &values)),
            )
        })
        .clone()
}

/// A stable short name for a set of values: the merge key of an issue, so
/// that only identical findings fold together. It reveals none of them.
fn digest<'a>(values: impl IntoIterator<Item = &'a str>) -> String {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    for v in values {
        v.hash(&mut h);
    }
    format!("{:016x}", h.finish())
}

/// `items` (already HTML-safe) as a list, cut at [`MAX_LISTED`].
fn list(items: &[String]) -> String {
    let mut out = String::from("<ul>");
    for item in items.iter().take(MAX_LISTED) {
        out.push_str("<li>");
        out.push_str(item);
        out.push_str("</li>");
    }
    out.push_str("</ul>");
    if items.len() > MAX_LISTED {
        out.push_str(&format!("And {} more.", items.len() - MAX_LISTED));
    }
    out
}

fn report(
    v: &mut Vec<ScanIssue>,
    def: CheckDef,
    entry: &HistEntry,
    ident: String,
    detail: String,
    evidence: ScanEvidence,
) {
    let mut i = mk(def.sev, def.name, entry, detail);
    i.confidence = def.confidence.into();
    i.ident = ident;
    v.push(i.with_evidence(vec![evidence]));
}

pub fn secrets(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    let Some(s) = script(cx) else { return };
    let found = find_secrets(&s.text, Some(BUDGET));
    if found.is_empty() {
        return;
    }
    let items: Vec<String> = found
        .iter()
        .map(|f| {
            format!(
                "{}: <b>{}</b>",
                f.kind,
                util::html_encode(&js_recon::mask(f.value))
            )
        })
        .collect();
    let detail = format!(
        "The script holds values with the shape of secrets:{}Each is masked here and in the evidence. Anyone who can load the script can read them: check whether they are live, revoke the ones that are, and keep secrets on the server.",
        list(&items)
    );
    report(
        v,
        CH_JS_SECRETS,
        cx.e,
        digest(found.iter().map(|f| f.value)),
        detail,
        evidence(cx, s),
    );
    // A token shape that is also common in harmless data is not a firm find.
    if found
        .iter()
        .all(|f| matches!(f.kind, "Hard-coded credential" | "JSON Web Token"))
        && let Some(i) = v.last_mut()
    {
        i.confidence = "Tentative".into();
    }
}

// ---------------------------------------------------------------- source maps

/// The source map a script names: its last `sourceMappingURL` comment, or
/// the response's `SourceMap` header.
fn map_reference(cx: &PassiveCtx, s: &Script) -> Option<String> {
    static RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?://|/\*)[#@][ \t]*sourceMappingURL=([^\s'"*]+)"#)
            .expect("source map comment pattern")
    });
    RE.captures_iter(&s.text)
        .last()
        .map(|c| c[1].to_string())
        .or_else(|| {
            ["SourceMap", "X-SourceMap"]
                .iter()
                .find_map(|h| util::get_header(&cx.p.headers, h))
        })
}

/// The files a source map names, and how many carry their content.
fn map_files(json: &str) -> Option<Vec<String>> {
    let map: serde_json::Value = serde_json::from_str(json).ok()?;
    let contents = map.get("sourcesContent").and_then(|c| c.as_array());
    let files: Vec<String> = map
        .get("sources")?
        .as_array()?
        .iter()
        .enumerate()
        .filter_map(|(n, name)| {
            let name: String = name.as_str()?.chars().take(200).collect();
            let text = contents.and_then(|c| c.get(n)).and_then(|t| t.as_str());
            Some(match text {
                Some(t) => format!("{name} ({} bytes of source included)", t.len()),
                None => name,
            })
        })
        .take(2_000)
        .collect();
    (!files.is_empty()).then_some(files)
}

fn files_detail(map: &str, files: &[String]) -> String {
    let items: Vec<String> = files.iter().map(|f| util::html_encode(f)).collect();
    format!(
        "The source map <b>{}</b> names these source files:{}A source map gives the original code, comments included, to anyone who can load it. Do not publish source maps in production.",
        util::html_encode(map),
        list(&items)
    )
}

pub fn source_map(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    let Some(s) = script(cx) else { return };
    let url = page_url(cx.e);
    match s.kind {
        Kind::Inline => {}
        // The map itself: report it on the scripts that were waiting.
        Kind::SourceMap => {
            let Some(state) = cx.state else { return };
            let (Some(files), Some(url)) = (
                map_files(&s.text),
                webprobe_js_static::js_static::resolve(&url, ""),
            ) else {
                return;
            };
            let masked = evidence(cx, s);
            for waiting in state.source_map_seen(&url, files.clone()) {
                report(
                    v,
                    CH_JS_SOURCE_MAP,
                    &waiting,
                    format!("files|{}", digest([url.as_str()])),
                    files_detail(&url, &files),
                    masked.clone(),
                );
            }
        }
        Kind::File => {
            let Some(reference) = map_reference(cx, s) else {
                return;
            };
            // A map written into the script itself.
            if let Some(data) = reference.strip_prefix("data:") {
                let files = data
                    .split_once("base64,")
                    .and_then(|(_, b)| {
                        base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b).ok()
                    })
                    .and_then(|b| map_files(&String::from_utf8_lossy(&b)));
                if let Some(files) = files {
                    report(
                        v,
                        CH_JS_SOURCE_MAP,
                        cx.e,
                        format!("files|{}", digest(files.iter().map(String::as_str))),
                        files_detail("written into the script", &files),
                        evidence(cx, s),
                    );
                }
                return;
            }
            let Some(map) = webprobe_js_static::js_static::resolve(&url, &reference) else {
                return;
            };
            let (ident, detail) = match cx.state.and_then(|st| st.source_map(&map)) {
                Some(files) => ("files", files_detail(&map, &files)),
                None => {
                    if let Some(state) = cx.state {
                        state.source_map_awaited(&map, cx.e);
                    }
                    (
                        "reference",
                        format!(
                            "The script names the source map <b>{}</b>. It has not been seen in the traffic, and WebProbe did not request it. A published source map gives the original code to anyone who can load it.",
                            util::html_encode(&map)
                        ),
                    )
                }
            };
            report(
                v,
                CH_JS_SOURCE_MAP,
                cx.e,
                format!("{ident}|{}", digest([map.as_str()])),
                detail,
                evidence(cx, s),
            );
        }
    }
}

// ---------------------------------------------------------------- npm packages

/// Modules that come with Node.js, so they are not registry packages.
const NODE_MODULES: &[&str] = &[
    "assert",
    "buffer",
    "child_process",
    "cluster",
    "console",
    "constants",
    "crypto",
    "dgram",
    "dns",
    "domain",
    "events",
    "fs",
    "http",
    "http2",
    "https",
    "module",
    "net",
    "os",
    "path",
    "perf_hooks",
    "process",
    "punycode",
    "querystring",
    "readline",
    "repl",
    "stream",
    "string_decoder",
    "timers",
    "tls",
    "tty",
    "url",
    "util",
    "v8",
    "vm",
    "worker_threads",
    "zlib",
];

/// The package of an import specifier: `@scope/name` or `name`, without
/// the path inside it. `None` for relative paths, URLs and Node's own.
fn package_of(specifier: &str) -> Option<String> {
    static NAME: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^(?:@[a-z0-9~-][a-z0-9._~-]*/)?[a-z0-9~-][a-z0-9._~-]*$")
            .expect("package name pattern")
    });
    if specifier.contains(':') {
        return None;
    }
    let parts = if specifier.starts_with('@') { 2 } else { 1 };
    let name = specifier
        .split('/')
        .take(parts)
        .collect::<Vec<_>>()
        .join("/");
    (NAME.is_match(&name) && !NODE_MODULES.contains(&name.as_str())).then_some(name)
}

fn packages(s: &Script) -> BTreeSet<String> {
    static IMPORT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"(?:\brequire\s*\(\s*|\bimport\s*\(\s*|\bimport\s*|\b(?:import|export)\b[^;'"()=]{0,300}?\bfrom\s*)["']([^"'\s]{1,214})["']"#,
        )
        .expect("import pattern")
    });
    // Bundles and source maps keep the folder a module was built from.
    static FOLDER: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"node_modules/((?:@[^/"'\\\s]+/)?[^/"'\\\s]+)/"#).expect("folder pattern")
    });
    let deadline = after_preparing(&[&IMPORT, &FOLDER]);
    let mut out = BTreeSet::new();
    let imports = (s.kind != Kind::SourceMap).then(|| IMPORT.captures_iter(&s.text));
    for c in imports
        .into_iter()
        .flatten()
        .chain(FOLDER.captures_iter(&s.text))
    {
        if Instant::now() >= deadline || out.len() >= 1_000 {
            break;
        }
        out.extend(package_of(&c[1]));
    }
    out
}

pub fn npm_packages(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    let Some(s) = script(cx) else { return };
    let names = packages(s);
    if names.is_empty() {
        return;
    }
    let items: Vec<String> = names.iter().map(|n| util::html_encode(n)).collect();
    let detail = format!(
        "The script names these packages:{}Check that each private one is registered to its owner in the public registry, or scoped, so that nobody else can publish it and have a build install theirs (dependency confusion). WebProbe did not ask any registry.",
        list(&items)
    );
    report(
        v,
        CH_JS_NPM_PACKAGES,
        cx.e,
        digest(names.iter().map(String::as_str)),
        detail,
        evidence(cx, s),
    );
}

// ---------------------------------------------------------------- addresses

/// What a URL points at, when that is worth listing.
fn address_class(host: &str, path: &str) -> Option<&'static str> {
    static API_PATH: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)/(?:api|graphql|v[0-9]{1,2})(?:/|$|\?)").expect("api path pattern")
    });
    let ends = |s: &str| host.ends_with(s);
    let aws = ends(".amazonaws.com");
    Some(
        if aws && (host.starts_with("s3.") || host.starts_with("s3-") || host.contains(".s3")) {
            "Amazon S3 storage"
        } else if host == "storage.googleapis.com" || ends(".storage.googleapis.com") {
            "Google Cloud Storage"
        } else if host == "firebasestorage.googleapis.com" || ends(".firebaseio.com") {
            "Firebase"
        } else if ends(".blob.core.windows.net") {
            "Azure Blob storage"
        } else if ends(".digitaloceanspaces.com") {
            "DigitalOcean Spaces"
        } else if ends(".r2.dev") || ends(".r2.cloudflarestorage.com") {
            "Cloudflare R2 storage"
        } else if aws && host.contains(".execute-api.") {
            "Amazon API Gateway"
        } else if ends(".azurewebsites.net") || ends(".cloudfunctions.net") || ends(".run.app") {
            "Cloud-hosted service"
        } else if host.starts_with("api.") || host.starts_with("api-") || API_PATH.is_match(path) {
            "API address"
        } else {
            return None;
        },
    )
}

fn addresses(text: &str) -> BTreeSet<(&'static str, String)> {
    static URL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?i)\b(https?|wss?|s3|gs)://([a-z0-9._-]+)(?::[0-9]+)?(/[^\s"'`<>\\]*)?"#)
            .expect("url pattern")
    });
    let deadline = after_preparing(&[&URL]);
    let mut out = BTreeSet::new();
    for c in URL.captures_iter(text) {
        if Instant::now() >= deadline || out.len() >= 1_000 {
            break;
        }
        let scheme = c[1].to_ascii_lowercase();
        let host = c[2].to_ascii_lowercase();
        let path = c.get(3).map_or("", |m| m.as_str());
        let class = match scheme.as_str() {
            "s3" => Some("Amazon S3 storage"),
            "gs" => Some("Google Cloud Storage"),
            _ => address_class(&host, path),
        };
        if let Some(class) = class {
            // Without the query, which can carry a signature or a token.
            let path = path.split(['?', '#']).next().unwrap_or("");
            out.insert((class, format!("{scheme}://{host}{path}")));
        }
    }
    out
}

pub fn cloud_urls(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    let Some(s) = script(cx) else { return };
    let found = addresses(&s.text);
    if found.is_empty() {
        return;
    }
    let items: Vec<String> = found
        .iter()
        .map(|(class, url)| format!("{class}: {}", util::html_encode(url)))
        .collect();
    let detail = format!(
        "The script names these storage and service addresses:{}Check that each storage location refuses anonymous listing and writing, and that each service asks for authentication.",
        list(&items)
    );
    report(
        v,
        CH_JS_CLOUD_URLS,
        cx.e,
        digest(found.iter().map(|(_, u)| u.as_str())),
        detail,
        evidence(cx, s),
    );
}

/// The domain the owner of `host` registered: its last two labels, or three
/// under a two-part suffix such as `co.uk`. `None` for addresses and single
/// names.
fn registered_domain(host: &str) -> Option<String> {
    if host.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    let labels: Vec<&str> = host.trim_end_matches('.').split('.').collect();
    let n = labels.len();
    if n < 2 {
        return None;
    }
    let two_part = labels[n - 1].len() == 2
        && ["ac", "co", "com", "edu", "gov", "net", "org"].contains(&labels[n - 2]);
    let take = if two_part { 3 } else { 2 };
    (n >= take).then(|| labels[n - take..].join("."))
}

fn named_subdomains(text: &str, host: &str) -> BTreeSet<String> {
    static NAME: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)\b(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.){2,}[a-z]{2,24}\b")
            .expect("host name pattern")
    });
    let host = host.to_ascii_lowercase();
    let mut out = BTreeSet::new();
    let Some(domain) = registered_domain(&host) else {
        return out;
    };
    let suffix = format!(".{domain}");
    let deadline = after_preparing(&[&NAME]);
    for m in NAME.find_iter(text) {
        if Instant::now() >= deadline || out.len() >= 1_000 {
            break;
        }
        let name = m.as_str().to_ascii_lowercase();
        if name != host && name.ends_with(&suffix) {
            out.insert(name);
        }
    }
    out
}

pub fn subdomains(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    let Some(s) = script(cx) else { return };
    let names = named_subdomains(&s.text, &cx.e.host);
    if names.is_empty() {
        return;
    }
    let items: Vec<String> = names.iter().map(|n| util::html_encode(n)).collect();
    let detail = format!(
        "The script names other hosts of this site's domain:{}They may be part of the application and worth adding to the scope, if the engagement allows it.",
        list(&items)
    );
    report(
        v,
        CH_JS_SUBDOMAINS,
        cx.e,
        digest(names.iter().map(String::as_str)),
        detail,
        evidence(cx, s),
    );
}

// ---------------------------------------------------------------- endpoints

pub fn endpoints(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    let Some(s) = script(cx) else { return };
    // A source map's strings are file names and code, not requests.
    if s.kind == Kind::SourceMap {
        return;
    }
    let origin = crate::net::history_host(cx.e);
    let mut paths =
        webprobe_crawl::crawl::resolve_links(&origin, &cx.e.path, js_recon::endpoints_in(&s.text));
    paths.truncate(500);
    if paths.is_empty() {
        return;
    }
    if let Some(state) = cx.state {
        state.add_script_links(&origin, &paths);
    }
    let items: Vec<String> = paths.iter().map(|p| util::html_encode(p)).collect();
    let detail = format!(
        "The script names these paths on this site, added to the site map as items not yet requested:{}",
        list(&items)
    );
    report(
        v,
        CH_JS_ENDPOINTS,
        cx.e,
        digest(paths.iter().map(String::as_str)),
        detail,
        evidence(cx, s),
    );
}

pub mod source_files;

#[cfg(test)]
mod tests;
