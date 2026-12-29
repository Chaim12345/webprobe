//! Passive subdomain enumeration and live-host probing, in the manner of
//! subfinder and httpx: names come from certificate-transparency logs
//! (Cert Spotter, then crt.sh), each name is resolved, and resolving names
//! are asked for `/` over HTTPS and HTTP to see which serve a site.
//!
//! The domain is sent to the certificate-transparency services named
//! above; nothing else leaves for third parties. The probes go to the
//! subdomains themselves.
//!
//! A name that does not resolve is asked for its alias (CNAME), of the
//! machine's own DNS servers. When the alias leads to a name that no longer
//! exists at a hosting service where anyone can register it, the name is
//! marked: whoever registers it gets the host (#2298).
//!
//! Shared by `webprobe-headless subdomains` and the `enumerate_subdomains`
//! agent tool; the desktop's "Find subdomains" site-map action runs it for
//! a host's domain.

use std::collections::BTreeSet;
use std::net::ToSocketAddrs;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

mod alias;
pub use alias::service_of;

/// One subdomain.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Subdomain {
    pub name: String,
    /// Addresses it resolves to (empty: it does not resolve).
    pub addresses: Vec<String>,
    /// The first URL that answered, with its status and title.
    pub url: Option<String>,
    pub status: Option<u16>,
    pub title: Option<String>,
    /// Not probed over HTTP: none of its URLs is in scope.
    pub out_of_scope: bool,
    /// What the name is an alias (CNAME) for, when it does not resolve.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    /// The hosting service of an alias that leads to a name which no longer
    /// exists there and which anyone can register: the host can be taken
    /// over.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub free_at: Option<&'static str>,
}

impl Subdomain {
    /// What to tell the user about a name that can be taken over.
    pub fn takeover_note(&self) -> Option<String> {
        let (alias, service) = (self.alias.as_ref()?, self.free_at?);
        Some(format!(
            "can be taken over: an alias for {alias}, which does not exist; {service} gives that name to whoever registers it"
        ))
    }
}

#[derive(Clone, Debug)]
pub struct SubdomainRun {
    pub domain: String,
    pub found: Vec<Subdomain>,
    /// Which sources answered, and how many names each gave.
    pub sources: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubdomainError(pub String);

impl std::fmt::Display for SubdomainError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Clone, Debug)]
pub struct SubdomainConfig {
    pub resolve: bool,
    pub probe: bool,
    pub threads: usize,
    /// Names to add to the passive ones (a word list run, say).
    pub extra: Vec<String>,
}

impl Default for SubdomainConfig {
    fn default() -> Self {
        Self {
            resolve: true,
            probe: true,
            threads: 32,
            extra: Vec::new(),
        }
    }
}

/// A raw response's body, with chunked transfer coding removed.
pub fn body_of(resp: &[u8]) -> Vec<u8> {
    let head_end = webprobe_support::util::find_head_end(resp).unwrap_or(resp.len());
    let head = String::from_utf8_lossy(&resp[..head_end]).to_ascii_lowercase();
    let body = &resp[head_end..];
    if !head.contains("transfer-encoding: chunked") {
        return body.to_vec();
    }
    let mut out = Vec::new();
    let mut rest = body;
    while let Some(nl) = rest.windows(2).position(|w| w == b"\r\n") {
        let size_txt = String::from_utf8_lossy(&rest[..nl]);
        let size =
            usize::from_str_radix(size_txt.split(';').next().unwrap_or("").trim(), 16).unwrap_or(0);
        rest = &rest[nl + 2..];
        if size == 0 || size > rest.len() {
            if size > rest.len() {
                out.extend_from_slice(rest);
            }
            break;
        }
        out.extend_from_slice(&rest[..size]);
        rest = rest.get(size + 2..).unwrap_or(&[]);
    }
    out
}

/// Names under `domain` in `text` (wildcards dropped, lower-cased).
pub fn names_in(text: &str, domain: &str) -> BTreeSet<String> {
    let domain = domain.to_ascii_lowercase();
    let suffix = format!(".{domain}");
    let mut out = BTreeSet::new();
    let mut cur = String::new();
    for c in text.chars().chain(std::iter::once(' ')) {
        if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '*' || c == '_' {
            cur.push(c.to_ascii_lowercase());
        } else if !cur.is_empty() {
            let n = cur.trim_start_matches("*.").trim_matches('.').to_string();
            if (n.ends_with(&suffix) || n == domain) && !n.contains('*') {
                out.insert(n);
            }
            cur.clear();
        }
    }
    out
}

/// How many pages of Cert Spotter's list are read, and the entries of one.
const SPOTTER_PAGES: usize = 10;
const SPOTTER_PAGE: usize = 100;

type Fetch<'a> = dyn Fn(&str) -> Option<Vec<u8>> + Sync + 'a;

/// Names from Cert Spotter (paged) and crt.sh. `fetch` gets a URL and
/// returns the raw response.
pub fn passive(domain: &str, fetch: &Fetch<'_>) -> (BTreeSet<String>, Vec<String>) {
    let mut all = BTreeSet::new();
    let mut notes = Vec::new();
    // Cert Spotter: pages of 100 issuances, `after` the last id.
    let mut after: Option<String> = None;
    let mut spotter = BTreeSet::new();
    let mut answered = false;
    let mut cut = String::new();
    for page in 1..=SPOTTER_PAGES {
        let mut url = format!(
            "https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names"
        );
        if let Some(a) = &after {
            url.push_str(&format!("&after={a}"));
        }
        let Some(resp) = fetch(&url) else { break };
        let body = body_of(&resp);
        let Ok(serde_json::Value::Array(items)) =
            serde_json::from_slice::<serde_json::Value>(&body)
        else {
            break;
        };
        answered = true;
        if items.is_empty() {
            break;
        }
        for it in &items {
            for n in it["dns_names"].as_array().into_iter().flatten() {
                if let Some(n) = n.as_str() {
                    spotter.extend(names_in(n, domain));
                }
            }
        }
        after = items
            .last()
            .and_then(|i| i["id"].as_str())
            .map(str::to_string);
        if items.len() < SPOTTER_PAGE || after.is_none() {
            break;
        }
        if page == SPOTTER_PAGES {
            let read = SPOTTER_PAGES * SPOTTER_PAGE;
            cut = format!(" (only the first {read} certificates were read)");
        }
    }
    if answered {
        notes.push(format!("certspotter: {}{cut}", spotter.len()));
    } else {
        notes.push("certspotter: no answer".into());
    }
    all.extend(spotter);
    let crt = fetch(&format!("https://crt.sh/?q=%25.{domain}&output=json"))
        .map(|r| body_of(&r))
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok());
    match crt {
        Some(serde_json::Value::Array(items)) => {
            let mut c = BTreeSet::new();
            for it in &items {
                for k in ["name_value", "common_name"] {
                    if let Some(v) = it[k].as_str() {
                        c.extend(names_in(v, domain));
                    }
                }
            }
            notes.push(format!("crt.sh: {}", c.len()));
            all.extend(c);
        }
        _ => notes.push("crt.sh: no answer".into()),
    }
    (all, notes)
}

pub(crate) fn title_of(body: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(&body[..body.len().min(64 * 1024)]);
    let low = text.to_ascii_lowercase();
    let i = low.find("<title")?;
    let start = i + low[i..].find('>')? + 1;
    let end = start + low[start..].find("</title")?;
    let t: String = text[start..end]
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    (!t.is_empty()).then(|| t.chars().take(120).collect())
}

fn status_of(resp: &[u8]) -> u16 {
    let line = resp.split(|b| *b == b'\n').next().unwrap_or(&[]);
    String::from_utf8_lossy(line)
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

/// Whether a request may go to a URL.
pub type InScope<'a> = dyn Fn(&str) -> bool + Sync + 'a;

/// Enumerate `domain`'s subdomains. `fetch` sends a GET for a URL and
/// returns the raw response (or None). A name is probed only at the URLs
/// `in_scope` allows (#1853); the certificate logs are asked either way.
pub fn run(
    domain: &str,
    cfg: &SubdomainConfig,
    fetch: &Fetch<'_>,
    in_scope: &InScope<'_>,
    stop: &AtomicBool,
) -> Result<SubdomainRun, SubdomainError> {
    let system = |name: &str| -> Vec<String> {
        (name, 0)
            .to_socket_addrs()
            .map(|it| it.map(|a| a.ip().to_string()).collect())
            .unwrap_or_default()
    };
    run_with(
        domain,
        cfg,
        fetch,
        in_scope,
        &system,
        &alias::system_alias,
        stop,
    )
}

/// [`run`] with the addresses of a name from `resolve`.
fn run_with(
    domain: &str,
    cfg: &SubdomainConfig,
    fetch: &Fetch<'_>,
    in_scope: &InScope<'_>,
    resolve: &(dyn Fn(&str) -> Vec<String> + Sync),
    alias_of: &(dyn Fn(&str) -> Option<String> + Sync),
    stop: &AtomicBool,
) -> Result<SubdomainRun, SubdomainError> {
    let domain = domain
        .trim()
        .trim_start_matches("*.")
        .trim_matches('.')
        .to_ascii_lowercase();
    if domain.is_empty() || !domain.contains('.') || domain.parse::<std::net::IpAddr>().is_ok() {
        return Err(SubdomainError(format!("not a domain: '{domain}'")));
    }
    let (mut names, sources) = passive(&domain, fetch);
    for e in &cfg.extra {
        let e = e.trim().trim_matches('.').to_ascii_lowercase();
        if e.is_empty() {
            continue;
        }
        let of_domain =
            e == domain || (e.strip_suffix(&domain)).is_some_and(|label| label.ends_with('.'));
        names.insert(if of_domain {
            e
        } else {
            format!("{e}.{domain}")
        });
    }
    names.insert(domain.clone());
    let names: Vec<String> = names.into_iter().collect();
    let next = AtomicUsize::new(0);
    let out = webprobe_support::sync::Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for _ in 0..cfg.threads.clamp(1, 256).min(names.len()) {
            s.spawn(|| {
                loop {
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    let i = next.fetch_add(1, Ordering::SeqCst);
                    let Some(name) = names.get(i) else { break };
                    let mut sub = Subdomain {
                        name: name.clone(),
                        addresses: Vec::new(),
                        url: None,
                        status: None,
                        title: None,
                        out_of_scope: false,
                        alias: None,
                        free_at: None,
                    };
                    if cfg.resolve || cfg.probe {
                        let mut addrs = resolve(name);
                        addrs.sort();
                        addrs.dedup();
                        sub.addresses = addrs;
                        // #2298: a name without an address may be an alias
                        // for a name that is gone.
                        if sub.addresses.is_empty() && cfg.resolve {
                            sub.alias = alias_of(name);
                            // Free only when the target has no address
                            // either: the first answer may have been lost.
                            sub.free_at =
                                (sub.alias.as_deref()).and_then(service_of).filter(|_| {
                                    sub.alias.as_deref().is_some_and(|a| resolve(a).is_empty())
                                });
                        }
                    }
                    if cfg.probe && !sub.addresses.is_empty() {
                        let urls: Vec<String> = (["https", "http"].iter())
                            .map(|scheme| format!("{scheme}://{name}/"))
                            .filter(|url| in_scope(url))
                            .collect();
                        sub.out_of_scope = urls.is_empty();
                        for url in urls {
                            if stop.load(Ordering::Relaxed) {
                                break;
                            }
                            if let Some(resp) = fetch(&url) {
                                let st = status_of(&resp);
                                if st != 0 {
                                    sub.url = Some(url);
                                    sub.status = Some(st);
                                    sub.title = title_of(&body_of(&resp));
                                    break;
                                }
                            }
                        }
                    }
                    out.lock().push(sub);
                }
            });
        }
    });
    let mut found = out.into_inner();
    found.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(SubdomainRun {
        domain,
        found,
        sources,
    })
}

/// [`run`] with requests over the engine's upstream stack.
pub fn run_on(
    shared: std::sync::Arc<crate::net::Shared>,
    domain: &str,
    cfg: &SubdomainConfig,
    in_scope: &InScope<'_>,
    stop: &AtomicBool,
) -> Result<SubdomainRun, SubdomainError> {
    let fetch = move |url: &str| -> Option<Vec<u8>> {
        let (origin, mut req) = crate::param_discovery::request_for_url(url)?;
        // Ask for an unencoded answer.
        req = webprobe_support::util::patch_header(&req, "Accept-Encoding", "identity");
        let (https, host, port, _) = crate::discovery::parse_origin(&origin)?;
        crate::discovery::sender_for(shared.clone(), https, host, port)(&req).ok()
    };
    run(domain, cfg, &fetch, in_scope, stop)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_pulled_out_of_certificate_text() {
        let got = names_in(
            "*.example.com\nwww.example.com, API.Example.com notexample.com x.example.co",
            "example.com",
        );
        let v: Vec<&str> = got.iter().map(String::as_str).collect();
        assert_eq!(v, vec!["api.example.com", "example.com", "www.example.com"]);
    }

    #[test]
    fn chunked_bodies_are_joined() {
        let r = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        assert_eq!(body_of(r), b"hello world");
        assert_eq!(
            title_of(b"<html><TITLE> My  App </title>"),
            Some("My App".into())
        );
    }

    /// #1862: a domain with more certificates than are read says so.
    #[test]
    fn a_list_cut_short_is_named_as_one() {
        let sources = |pages: usize| {
            let asked = AtomicUsize::new(0);
            let fetch = |url: &str| -> Option<Vec<u8>> {
                if !url.contains("certspotter") {
                    return None;
                }
                let page = asked.fetch_add(1, Ordering::SeqCst);
                let count = if page < pages { 100 } else { 0 };
                let items: Vec<String> = (page * 100..page * 100 + count)
                    .map(|i| format!(r#"{{"id":"{i}","dns_names":["h{i}.corp.test"]}}"#))
                    .collect();
                Some(format!("HTTP/1.1 200 OK\r\n\r\n[{}]", items.join(",")).into_bytes())
            };
            passive("corp.test", &fetch).1.swap_remove(0)
        };
        assert_eq!(sources(9), "certspotter: 900");
        assert_eq!(
            sources(30),
            "certspotter: 1000 (only the first 1000 certificates were read)"
        );
    }

    #[test]
    fn sources_are_paged_merged_and_probed() {
        let fetch = |url: &str| -> Option<Vec<u8>> {
            let body = if url.contains("certspotter") && !url.contains("after=") {
                let items: Vec<String> = (0..100)
                    .map(|i| format!(r#"{{"id":"{i}","dns_names":["h{i}.corp.test"]}}"#))
                    .collect();
                format!("[{}]", items.join(","))
            } else if url.contains("certspotter") {
                r#"[{"id":"200","dns_names":["*.corp.test","localhost.corp.test"]}]"#.into()
            } else if url.contains("crt.sh") {
                r#"[{"name_value":"mail.corp.test\nwww.corp.test"}]"#.into()
            } else {
                return None;
            };
            Some(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
                .into_bytes(),
            )
        };
        let cfg = SubdomainConfig {
            resolve: false,
            probe: false,
            extra: vec!["dev".into()],
            ..Default::default()
        };
        let got = run(
            "corp.test",
            &cfg,
            &fetch,
            &|_| true,
            &AtomicBool::new(false),
        )
        .unwrap();
        let names: Vec<&str> = got.found.iter().map(|s| s.name.as_str()).collect();
        assert!(names.contains(&"h99.corp.test") && names.contains(&"localhost.corp.test"));
        assert!(names.contains(&"mail.corp.test") && names.contains(&"dev.corp.test"));
        assert!(names.contains(&"corp.test"));
        assert_eq!(got.sources, vec!["certspotter: 102", "crt.sh: 2"]);
        assert!(run("10.0.0.1", &cfg, &fetch, &|_| true, &AtomicBool::new(false)).is_err());
    }

    /// #2298: a name that does not resolve and is an alias for a name that
    /// is gone at a hosting service is marked. One whose alias leads
    /// elsewhere, or still resolves, is not.
    #[test]
    fn a_name_whose_alias_leads_to_a_free_hosting_name_is_marked() {
        let fetch = |_: &str| -> Option<Vec<u8>> { None };
        let cfg = SubdomainConfig {
            extra: ["gone", "moved", "back", "live", "none"]
                .map(String::from)
                .to_vec(),
            ..Default::default()
        };
        let resolve = |name: &str| match name {
            "live.corp.test" | "corp-back.azurewebsites.net" => vec!["192.0.2.1".to_string()],
            _ => Vec::new(),
        };
        let asked = webprobe_support::sync::Mutex::new(Vec::new());
        let alias_of = |name: &str| {
            asked.lock().push(name.to_string());
            match name {
                "gone.corp.test" => Some("corp-gone.azurewebsites.net".to_string()),
                "moved.corp.test" => Some("old.other-corp.test".to_string()),
                // The address was not found at first, and the target is there.
                "back.corp.test" => Some("corp-back.azurewebsites.net".to_string()),
                _ => None,
            }
        };
        let stop = AtomicBool::new(false);
        let got = run_with(
            "corp.test",
            &cfg,
            &fetch,
            &|_| true,
            &resolve,
            &alias_of,
            &stop,
        )
        .unwrap();
        let of = |name: &str| got.found.iter().find(|s| s.name == name).unwrap();
        let gone = of("gone.corp.test");
        assert_eq!(gone.alias.as_deref(), Some("corp-gone.azurewebsites.net"));
        assert_eq!(gone.free_at, Some("Azure App Service"));
        let note = gone.takeover_note().unwrap();
        assert!(note.contains("corp-gone.azurewebsites.net") && note.contains("Azure App Service"));
        let json = serde_json::to_string(gone).unwrap();
        assert!(json.contains(r#""free_at":"Azure App Service""#), "{json}");
        // The alias is shown, and nothing is claimed about it.
        assert_eq!(
            of("moved.corp.test").alias.as_deref(),
            Some("old.other-corp.test")
        );
        for name in [
            "moved.corp.test",
            "back.corp.test",
            "none.corp.test",
            "live.corp.test",
        ] {
            assert_eq!(of(name).free_at, None, "{name}");
            assert_eq!(of(name).takeover_note(), None, "{name}");
        }
        // A name with an address is not asked for its alias, and has no new
        // field in its JSON.
        assert!(!asked.lock().contains(&"live.corp.test".to_string()));
        assert!(
            !serde_json::to_string(of("live.corp.test"))
                .unwrap()
                .contains("alias")
        );
    }

    /// #1853: a name out of scope is listed and gets no request.
    #[test]
    fn names_out_of_scope_are_not_probed() {
        let asked = webprobe_support::sync::Mutex::new(Vec::new());
        let fetch = |url: &str| -> Option<Vec<u8>> {
            asked.lock().push(url.to_string());
            (!url.contains("/v1/") && !url.contains("crt.sh"))
                .then(|| b"HTTP/1.1 200 OK\r\n\r\n<title>x</title>".to_vec())
        };
        let cfg = SubdomainConfig {
            extra: vec!["in".into(), "out".into(), "notcorp.test".into()],
            ..Default::default()
        };
        let in_scope = |url: &str| url.starts_with("http://in.corp.test");
        let resolve = |_: &str| vec!["192.0.2.1".to_string()];
        let stop = AtomicBool::new(false);
        let no_alias = |_: &str| None;
        let got = run_with(
            "corp.test",
            &cfg,
            &fetch,
            &in_scope,
            &resolve,
            &no_alias,
            &stop,
        )
        .unwrap();
        let probes: Vec<String> = (asked.into_inner().into_iter())
            .filter(|url| url.contains("corp.test/"))
            .collect();
        assert_eq!(probes, ["http://in.corp.test/"]);
        let of = |name: &str| got.found.iter().find(|s| s.name == name).unwrap();
        assert!(!of("in.corp.test").out_of_scope);
        assert_eq!(of("in.corp.test").status, Some(200));
        assert!(of("out.corp.test").out_of_scope && of("corp.test").out_of_scope);
        // A word that only ends in the same letters is no name of the domain.
        assert!(got.found.iter().all(|s| s.name != "notcorp.test"));
        of("notcorp.test.corp.test");
    }
}
