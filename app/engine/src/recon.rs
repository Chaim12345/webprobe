//! One-shot recon of a domain or a URL, chaining the recon tools the way a
//! subfinder | httpx | wappalyzer | linkfinder | feroxbuster pipeline does:
//! certificate-transparency names are resolved and probed, and each live
//! site is fingerprinted, its pages and scripts read for endpoints and
//! secrets, and (when asked) its content brute-forced.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::js_recon::{self, Secret};
use crate::subdomains::{self, Subdomain, SubdomainConfig};
use crate::tech_detect::{self, Tech};

/// Words from the head of each bundled list used for recon's quick
/// content pass.
pub const QUICK_FILES: usize = 300;
pub const QUICK_DIRS: usize = 700;

#[derive(Clone, Debug)]
pub struct ReconConfig {
    /// Enumerate subdomains when the target is a bare domain (default).
    pub subdomains: bool,
    /// Most live sites to look at.
    pub max_hosts: usize,
    /// Sites looked at at once.
    pub threads: usize,
    /// Most scripts fetched per site.
    pub max_scripts: usize,
    /// Brute-force content on each site with the bundled lists.
    pub discover: bool,
    /// Request cap for each site's content discovery.
    pub discover_max_requests: usize,
}

impl Default for ReconConfig {
    fn default() -> Self {
        Self {
            subdomains: true,
            max_hosts: 50,
            threads: 8,
            max_scripts: 20,
            discover: false,
            discover_max_requests: 2000,
        }
    }
}

/// What was learnt about one live site.
#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct HostReport {
    pub url: String,
    pub status: Option<u16>,
    pub title: Option<String>,
    pub technologies: Vec<Tech>,
    /// Endpoints named by the page and its scripts.
    pub endpoints: Vec<String>,
    pub secrets: Vec<Secret>,
    /// Content discovery hits, as "status path".
    pub content: Vec<String>,
    /// Responses read for this site.
    pub responses: usize,
    /// Scripts of the page left unread because they are out of scope.
    pub scripts_out_of_scope: usize,
}

#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct ReconReport {
    pub target: String,
    pub subdomains: Vec<Subdomain>,
    pub sources: Vec<String>,
    pub hosts: Vec<HostReport>,
    /// Names and sites left out because the scope rejected them. No
    /// request goes to them.
    pub out_of_scope: usize,
    /// Live sites left out because of `max_hosts`.
    pub over_limit: usize,
}

#[derive(Debug)]
pub struct ReconError(pub String);

impl std::fmt::Display for ReconError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Fetches a URL; `None` when it cannot be fetched.
pub type Fetch<'a> = dyn Fn(&str) -> Option<Vec<u8>> + Sync + 'a;
/// Content discovery on an origin; returns "status path" lines.
pub type Discover<'a> = dyn Fn(&str) -> Vec<String> + Sync + 'a;

/// Look at one live site: fingerprint the page, read it and its scripts,
/// each only where `in_scope` allows the request (#1853).
pub fn analyse_host(
    url: &str,
    cfg: &ReconConfig,
    fetch: &Fetch<'_>,
    in_scope: &subdomains::InScope<'_>,
    stop: &AtomicBool,
) -> HostReport {
    let mut rep = HostReport {
        url: url.to_string(),
        ..Default::default()
    };
    let Some(page) = fetch(url) else {
        return rep;
    };
    rep.responses = 1;
    rep.status = crate::resource_pool::status_of(&page);
    rep.title = subdomains::title_of(&subdomains::body_of(&page));
    let mut pages: Vec<(Vec<u8>, String)> = Vec::new();
    let mut c = js_recon::Collector::default();
    c.add(&page, url);
    let mut scripts = js_recon::script_urls(&page, url);
    scripts.sort();
    scripts.dedup();
    let found = scripts.len();
    scripts.retain(|s| in_scope(s));
    rep.scripts_out_of_scope = found - scripts.len();
    let origin = origin_of(url);
    for s in scripts.into_iter().take(cfg.max_scripts) {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        if let Some(r) = fetch(&s) {
            rep.responses += 1;
            c.add(&r, &s);
            // Scripts on the same site count towards fingerprinting too.
            if origin_of(&s) == origin {
                pages.push((r, s));
            }
        }
    }
    pages.insert(0, (page, url.to_string()));
    rep.technologies =
        tech_detect::detect_all(pages.iter().map(|(r, u)| (r.as_slice(), u.clone())));
    let r = c.finish();
    rep.endpoints = r.endpoints.into_iter().map(|e| e.value).collect();
    rep.secrets = r.secrets;
    rep
}

fn origin_of(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return String::new();
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    format!(
        "{}://{}",
        scheme.to_ascii_lowercase(),
        host.to_ascii_lowercase()
    )
}

/// Whether `target` is a URL (otherwise a domain).
fn is_url(target: &str) -> bool {
    target.contains("://")
}

/// Run the pipeline. `in_scope` is asked before every request except those
/// to the certificate logs; `discover` is used when `cfg.discover` is on.
pub fn run(
    target: &str,
    cfg: &ReconConfig,
    sub_cfg: &SubdomainConfig,
    fetch: &Fetch<'_>,
    discover: &Discover<'_>,
    in_scope: &subdomains::InScope<'_>,
    stop: &AtomicBool,
) -> Result<ReconReport, ReconError> {
    let target = target.trim();
    if target.is_empty() {
        return Err(ReconError("no target given".into()));
    }
    let mut report = ReconReport {
        target: target.to_string(),
        ..Default::default()
    };
    let mut live: Vec<String> = Vec::new();
    if is_url(target) {
        if in_scope(target) {
            live.push(target.to_string());
        } else {
            report.out_of_scope = 1;
        }
    } else if cfg.subdomains {
        let mut sc = sub_cfg.clone();
        sc.resolve = true;
        sc.probe = true;
        let done = subdomains::run(target, &sc, fetch, in_scope, stop)
            .map_err(|e| ReconError(e.to_string()))?;
        report.out_of_scope = done.found.iter().filter(|s| s.out_of_scope).count();
        live.extend(done.found.iter().filter_map(|s| s.url.clone()));
        report.subdomains = done.found;
        report.sources = done.sources;
    } else {
        let urls =
            ["https", "http"].map(|scheme| format!("{scheme}://{}/", target.trim_end_matches('/')));
        report.out_of_scope = usize::from(!urls.iter().any(|u| in_scope(u)));
        for u in urls.into_iter().filter(|u| in_scope(u)) {
            if fetch(&u).is_some() {
                live.push(u);
                break;
            }
        }
    }
    live.sort();
    live.dedup();
    if live.len() > cfg.max_hosts {
        report.over_limit = live.len() - cfg.max_hosts;
        live.truncate(cfg.max_hosts);
    }
    let slots: Vec<webprobe_support::sync::Mutex<Option<HostReport>>> =
        live.iter().map(|_| Default::default()).collect();
    let next = AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..cfg.threads.clamp(1, 64).min(live.len().max(1)) {
            s.spawn(|| {
                let _tool = crate::net::tool_scope("Target");
                loop {
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(url) = live.get(i) else { break };
                    let mut rep = analyse_host(url, cfg, fetch, in_scope, stop);
                    if cfg.discover && rep.status.is_some() && !stop.load(Ordering::Relaxed) {
                        rep.content = discover(&origin_of(url));
                    }
                    *slots[i].lock() = Some(rep);
                }
            });
        }
    });
    report.hosts = slots.into_iter().filter_map(|m| m.into_inner()).collect();
    Ok(report)
}

/// What monitoring, API descriptions and frameworks serve at an address of
/// their own, often to everybody. The common word lists have them far down or
/// not at all.
const OPEN_ENDPOINTS: &[&str] = &[
    "metrics",
    "prometheus",
    "health",
    "healthz",
    "status",
    "actuator",
    "actuator/env",
    "actuator/mappings",
    "actuator/prometheus",
    "manage/env",
    "jolokia/list",
    "debug/pprof/",
    "debug/vars",
    "server-status",
    "server-info",
    "nginx_status",
    "swagger.json",
    "openapi.json",
    "v2/api-docs",
    "v3/api-docs",
    "api-docs",
    "swagger-ui.html",
    "graphql",
    "graphiql",
    ".env",
    ".git/HEAD",
    "phpinfo.php",
    "elmah.axd",
    "trace.axd",
];

/// A quick content pass on `origin`: [`OPEN_ENDPOINTS`], then the heads of the
/// bundled lists, which are ordered by how common a name is, two levels deep,
/// each at most `max_requests` requests (0: no cap), until `stop`.
pub fn quick_discover(
    shared: std::sync::Arc<crate::net::Shared>,
    origin: &str,
    max_requests: usize,
    stop: &AtomicBool,
) -> Vec<crate::discovery::Found> {
    let words = |list: &[&str]| list.iter().map(ToString::to_string).collect();
    let open = crate::discovery::DiscoveryConfig {
        mode: crate::discovery::DiscoverMode::FilesOnly,
        recurse: false,
        file_words: words(OPEN_ENDPOINTS),
        extensions: Vec::new(),
        test_variants: false,
        test_numbers: false,
        learn_names: false,
        test_observed_extensions: false,
        max_requests,
        ..Default::default()
    };
    let mut found = crate::discovery::run_to_end(shared.clone(), origin, open, stop, |_| {})
        .map(|f| f.found)
        .unwrap_or_default();
    let (mut files, mut dirs, _) = crate::discovery::default_words();
    files.truncate(QUICK_FILES);
    dirs.truncate(QUICK_DIRS);
    let dc = crate::discovery::DiscoveryConfig {
        file_words: files,
        dir_words: dirs,
        test_variants: false,
        test_numbers: false,
        learn_names: false,
        test_observed_extensions: false,
        max_depth: 2,
        max_requests,
        ..Default::default()
    };
    let more = crate::discovery::run_to_end(shared, origin, dc, stop, |_| {})
        .map(|f| f.found)
        .unwrap_or_default();
    found.extend(more);
    let mut seen = std::collections::HashSet::new();
    found.retain(|f| seen.insert(f.path.trim_end_matches('/').to_string()));
    found
}

/// [`run`] over the engine's upstream stack.
pub fn run_on(
    shared: std::sync::Arc<crate::net::Shared>,
    target: &str,
    cfg: &ReconConfig,
    in_scope: &subdomains::InScope<'_>,
    stop: &AtomicBool,
) -> Result<ReconReport, ReconError> {
    let sh = shared.clone();
    let fetch = move |url: &str| -> Option<Vec<u8>> {
        let (origin, mut req) = crate::param_discovery::request_for_url(url)?;
        req = webprobe_support::util::patch_header(&req, "Accept-Encoding", "identity");
        let (https, host, port, _) = crate::discovery::parse_origin(&origin)?;
        crate::discovery::sender_for(sh.clone(), https, host, port)(&req).ok()
    };
    let max = cfg.discover_max_requests;
    let discover = move |origin: &str| -> Vec<String> {
        quick_discover(shared.clone(), origin, max, stop)
            .iter()
            .map(|x| format!("{} {}", x.status, x.path))
            .collect()
    };
    run(
        target,
        cfg,
        &SubdomainConfig::default(),
        &fetch,
        &discover,
        in_scope,
        stop,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_quick_pass_asks_for_what_monitoring_serves() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).unwrap_or(0);
                let line = String::from_utf8_lossy(&buf[..n]).into_owned();
                let (status, body) = match line.split(' ').nth(1).unwrap_or_default() {
                    "/metrics" => ("200 OK", "# HELP up Up.\n# TYPE up gauge\nup 1\n"),
                    "/actuator/env" => ("200 OK", "{\"activeProfiles\":[]}"),
                    "/admin/" => ("200 OK", "<html>the admin page</html>"),
                    _ => ("404 Not Found", "no"),
                };
                let _ = stream.write_all(
                    format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                );
            }
        });
        let stop = AtomicBool::new(false);
        let origin = format!("http://127.0.0.1:{port}");
        let found = quick_discover(crate::net::Shared::in_memory(), &origin, 300, &stop);
        let mut paths: Vec<&str> = found.iter().map(|f| f.path.as_str()).collect();
        paths.sort_unstable();
        assert_eq!(paths, ["/actuator/env", "/admin/", "/metrics"]);
    }

    fn site(url: &str) -> Option<Vec<u8>> {
        match url {
            "http://a.test/" => Some(
                b"HTTP/1.1 200 OK\r\nServer: nginx/1.25.3\r\nContent-Type: text/html\r\n\r\n<html><title>Shop</title><script src=\"/app.js\"></script><a href=\"/login\">x</a></html>"
                    .to_vec(),
            ),
            "http://a.test/app.js" => Some(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\n\r\nfetch('/api/v2/orders');var k='AKIAIOSFODNN7ABCDEFG';"
                    .to_vec(),
            ),
            _ => None,
        }
    }

    #[test]
    fn a_site_is_fingerprinted_and_its_scripts_read() {
        let r = analyse_host(
            "http://a.test/",
            &ReconConfig::default(),
            &site,
            &|_| true,
            &AtomicBool::new(false),
        );
        assert_eq!(r.status, Some(200));
        assert_eq!(r.title.as_deref(), Some("Shop"));
        assert_eq!(r.responses, 2);
        assert!(
            r.technologies.iter().any(|t| t.name == "Nginx"),
            "{:?}",
            r.technologies
        );
        assert!(
            r.endpoints.iter().any(|e| e == "/api/v2/orders"),
            "{:?}",
            r.endpoints
        );
        assert!(
            r.secrets.iter().any(|s| s.kind.contains("AWS")),
            "{:?}",
            r.secrets
        );
    }

    #[test]
    fn a_url_target_skips_enumeration_and_scope_is_applied() {
        let none = |_: &str| -> Vec<String> { vec!["200 /admin/".into()] };
        let cfg = ReconConfig {
            discover: true,
            ..Default::default()
        };
        let stop = AtomicBool::new(false);
        let r = run(
            "http://a.test/",
            &cfg,
            &SubdomainConfig::default(),
            &site,
            &none,
            &|_| true,
            &stop,
        )
        .unwrap();
        assert!(r.subdomains.is_empty());
        assert_eq!(r.hosts.len(), 1);
        assert_eq!(r.hosts[0].content, vec!["200 /admin/".to_string()]);
        let r = run(
            "http://a.test/",
            &cfg,
            &SubdomainConfig::default(),
            &site,
            &none,
            &|_| false,
            &stop,
        )
        .unwrap();
        assert!(r.hosts.is_empty());
        assert_eq!(r.out_of_scope, 1);
    }

    #[test]
    fn a_bare_domain_without_enumeration_probes_https_then_http() {
        let stop = AtomicBool::new(false);
        let cfg = ReconConfig {
            subdomains: false,
            ..Default::default()
        };
        let r = run(
            "a.test",
            &cfg,
            &SubdomainConfig::default(),
            &site,
            &|_| Vec::new(),
            &|_| true,
            &stop,
        )
        .unwrap();
        assert_eq!(r.hosts.len(), 1);
        assert_eq!(r.hosts[0].url, "http://a.test/");
    }

    /// #1853: neither the site nor its scripts are asked for out of scope.
    #[test]
    fn nothing_out_of_scope_is_requested() {
        let asked = webprobe_support::sync::Mutex::new(Vec::new());
        let fetch = |url: &str| -> Option<Vec<u8>> {
            asked.lock().push(url.to_string());
            (url == "http://a.test/").then(|| {
                b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<script src=\"/app.js\"></script><script src=\"http://cdn.test/lib.js\"></script>"
                    .to_vec()
            })
        };
        let cfg = ReconConfig {
            subdomains: false,
            ..Default::default()
        };
        let go = |target: &str| {
            asked.lock().clear();
            let r = run(
                target,
                &cfg,
                &SubdomainConfig::default(),
                &fetch,
                &|_| Vec::new(),
                &|url| url.starts_with("http://a.test/"),
                &AtomicBool::new(false),
            )
            .unwrap();
            (r, asked.lock().clone())
        };
        for target in ["http://a.test/", "a.test"] {
            let (r, asked) = go(target);
            assert_eq!(r.hosts[0].scripts_out_of_scope, 1);
            assert!(asked.contains(&"http://a.test/app.js".to_string()));
            assert!(
                asked.iter().all(|u| u.starts_with("http://a.test/")),
                "{asked:?}"
            );
        }
        for target in ["http://b.test/", "b.test"] {
            let (r, asked) = go(target);
            assert_eq!((r.out_of_scope, asked.len()), (1, 0), "{asked:?}");
        }
    }
}
