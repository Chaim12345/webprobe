//! Virtual-host discovery, as `gobuster vhost` and ffuf with a fuzzed Host
//! header do it: requests go to one server with `Host: word.domain`, and a
//! name whose answer differs from a made-up name's is a site the server
//! hosts. Finds sites with no public DNS record (staging, admin, internal
//! hosts) behind a shared address.
//!
//! Shared by `webprobe-headless vhosts`, the `discover_vhosts` agent tool
//! and the desktop's "Discover virtual hosts" site-map action.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::steady::{Budget, Control, Sender, Steady, status_of};

#[derive(Clone, Debug)]
pub struct VhostConfig {
    /// The domain names are tried under (`word.domain`).
    pub domain: String,
    pub words: Vec<String>,
    pub threads: usize,
    /// Cap on requests; 0 means none.
    pub max_requests: usize,
    /// Never report these statuses (as gobuster's --exclude-status).
    pub hide_status: Vec<u16>,
}

impl Default for VhostConfig {
    fn default() -> Self {
        Self {
            domain: String::new(),
            words: Vec::new(),
            threads: 32,
            max_requests: 0,
            hide_status: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct Vhost {
    pub host: String,
    pub status: u16,
    pub length: usize,
    /// Where a redirect points, if the answer is one.
    pub location: Option<String>,
    #[serde(skip)]
    pub response: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct VhostRun {
    pub found: Vec<Vhost>,
    pub sent: usize,
    /// Requests that got no answer.
    pub failed: usize,
    pub stopped: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VhostError(pub String);

impl std::fmt::Display for VhostError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// SecLists' 5,000 most common subdomain names (MIT; see
/// data/wordlists/README.md).
pub fn default_vhost_words() -> &'static [&'static str] {
    static WORDS: std::sync::LazyLock<Vec<&'static str>> = std::sync::LazyLock::new(|| {
        include_str!("../data/wordlists/subdomains-top5000.txt")
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect()
    });
    &WORDS
}

/// The registrable-looking domain of a host name: the host itself for a
/// two-label name, else the host without its first label. None for an IP
/// address, which has no domain to put names under.
pub fn domain_of(host: &str) -> Option<String> {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.parse::<std::net::IpAddr>().is_ok() || !host.contains('.') {
        return None;
    }
    let labels: Vec<&str> = host.split('.').collect();
    Some(if labels.len() <= 2 {
        host
    } else {
        labels[1..].join(".")
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Shape {
    status: u16,
    length: usize,
    words: usize,
    /// The body with the requested name removed.
    text: String,
}

/// The body with every mention of `host` removed, since pages often print
/// the name they were asked for.
fn shape(resp: &[u8], host: &str) -> Shape {
    let head = webprobe_support::util::find_head_end(resp).unwrap_or(resp.len());
    let body = String::from_utf8_lossy(&resp[head..]).replace(host, "");
    Shape {
        status: status_of(resp),
        length: body.len(),
        words: body.split_whitespace().count(),
        text: body,
    }
}

fn location(resp: &[u8]) -> Option<String> {
    let head = webprobe_support::util::find_head_end(resp).unwrap_or(resp.len());
    String::from_utf8_lossy(&resp[..head])
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("location")
                .then(|| v.trim().to_string())
        })
}

/// Whether `s` answers like a name the server does not know. When the two
/// made-up names got the same page, only that page counts as unknown;
/// otherwise their difference sets the noise allowed in length and words.
fn like_unknown(s: &Shape, a: &Shape, b: &Shape) -> bool {
    if s.status != a.status && s.status != b.status {
        return false;
    }
    if a.text == b.text {
        return s.text == a.text;
    }
    let len_slack = a.length.abs_diff(b.length) * 2 + a.length / 20 + 32;
    let word_slack = a.words.abs_diff(b.words) * 2 + a.words / 20 + 2;
    s.length.abs_diff(a.length) <= len_slack && s.words.abs_diff(a.words) <= word_slack
}

fn request(path: &str, host: &str) -> Vec<u8> {
    format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 (WebProbe)\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    )
    .into_bytes()
}

/// Try `cfg.words` as virtual hosts of the server `send` reaches, asking
/// for `path`.
pub fn run(
    path: &str,
    cfg: &VhostConfig,
    send: &Sender,
    stop: &AtomicBool,
) -> Result<VhostRun, VhostError> {
    let domain = cfg.domain.trim().trim_matches('.').to_ascii_lowercase();
    if domain.is_empty() {
        return Err(VhostError(
            "no domain to try names under; give one (the target is an IP address)".into(),
        ));
    }
    let salt = webprobe_support::util::now_secs() & 0xffffff;
    let made_up = |n: u32| format!("wp{salt:06x}{n}.{domain}");
    let probe = |host: &str| -> Result<Vec<u8>, VhostError> {
        send(&request(path, host))
            .map_err(|e| VhostError(format!("request to the server failed: {e}")))
    };
    let (ha, hb) = (made_up(1), made_up(2));
    let a = shape(&probe(&ha)?, &ha);
    let b = shape(&probe(&hb)?, &hb);
    if a.status == 429 {
        return Err(VhostError(
            "the server refuses requests with status 429 from the start".into(),
        ));
    }
    let steady = Steady::new(send.clone(), &[]);
    let (first, second, known) = (a.clone(), b.clone(), request(path, &ha));
    steady.set_control(Control {
        request: Box::new(move || known.clone()),
        status: a.status,
        same: Box::new(move |resp| like_unknown(&shape(resp, &ha), &first, &second)),
    });
    let sent = AtomicUsize::new(2);
    let on = Budget {
        stop,
        sent: &sent,
        max: cfg.max_requests,
    };
    let capped = AtomicBool::new(false);
    let mut seen = std::collections::BTreeSet::new();
    let names: Vec<String> = cfg
        .words
        .iter()
        .map(|w| w.trim().trim_matches('.').to_ascii_lowercase())
        .filter(|w| {
            !w.is_empty()
                && w.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"-._".contains(&c))
        })
        .map(|w| format!("{w}.{domain}"))
        .filter(|h| seen.insert(h.clone()))
        .collect();
    let next = AtomicUsize::new(0);
    let found = webprobe_support::sync::Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for _ in 0..cfg.threads.clamp(1, 256).min(names.len().max(1)) {
            s.spawn(|| {
                let _tool = crate::net::tool_scope("Target");
                loop {
                    if stop.load(Ordering::Relaxed) || steady.halted() {
                        break;
                    }
                    let i = next.fetch_add(1, Ordering::SeqCst);
                    let Some(host) = names.get(i) else { break };
                    let n = sent.fetch_add(1, Ordering::SeqCst);
                    if cfg.max_requests != 0 && n >= cfg.max_requests {
                        sent.fetch_sub(1, Ordering::SeqCst);
                        capped.store(true, Ordering::SeqCst);
                        stop.store(true, Ordering::SeqCst);
                        break;
                    }
                    let known = |sh: &Shape| {
                        sh.status == 0
                            || cfg.hide_status.contains(&sh.status)
                            || like_unknown(sh, &a, &b)
                    };
                    let counts = |resp: &[u8]| !known(&shape(resp, host));
                    let Some(answer) = steady.sure(&request(path, host), on, &counts) else {
                        continue;
                    };
                    let resp = answer.resp;
                    let sh = shape(&resp, host);
                    if known(&sh) {
                        continue;
                    }
                    found.lock().push(Vhost {
                        host: host.clone(),
                        status: sh.status,
                        length: sh.length,
                        location: location(&resp),
                        response: resp,
                    });
                }
            });
        }
    });
    let mut found = found.into_inner();
    found.sort_by(|x, y| x.host.cmp(&y.host));
    let stopped = if capped.load(Ordering::SeqCst) {
        Some(format!("Request cap of {} reached", cfg.max_requests))
    } else if let Some(why) = steady.why() {
        Some(why)
    } else if stop.load(Ordering::SeqCst) {
        Some("Stopped".into())
    } else {
        None
    };
    Ok(VhostRun {
        found,
        sent: sent.load(Ordering::SeqCst),
        failed: steady.failed(),
        stopped,
    })
}

/// [`run`] against the server of `url` (`scheme://host[:port]/path`) over
/// the engine's upstream stack. The domain defaults to the URL host's.
pub fn run_on(
    shared: std::sync::Arc<crate::net::Shared>,
    url: &str,
    mut cfg: VhostConfig,
    stop: &AtomicBool,
) -> Result<VhostRun, VhostError> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| VhostError(format!("not a URL: {url}")))?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (https, host, port, _) = crate::discovery::parse_origin(&format!("{scheme}://{authority}"))
        .ok_or_else(|| VhostError(format!("not a URL: {url}")))?;
    if cfg.domain.trim().is_empty() {
        cfg.domain = domain_of(&host).unwrap_or_default();
    }
    let send = crate::discovery::sender_for(shared, https, host, port);
    run(path, &cfg, &send, stop)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn host_of(req: &[u8]) -> String {
        String::from_utf8_lossy(req)
            .lines()
            .find_map(|l| l.strip_prefix("Host: ").map(str::to_string))
            .unwrap_or_default()
    }

    /// A server with a default site that prints the requested name, plus
    /// `admin` and `staging` sites (staging redirects).
    fn server() -> Sender {
        Arc::new(|req: &[u8]| {
            let host = host_of(req);
            let (status, extra, body) = match host.as_str() {
                "admin.example.test" => (
                    "200 OK",
                    "",
                    "<h1>Admin console</h1><form>login</form>".to_string(),
                ),
                "staging.example.test" => (
                    "302 Found",
                    "Location: https://sso.example.test/\r\n",
                    String::new(),
                ),
                _ => (
                    "200 OK",
                    "",
                    format!("<p>Welcome to {host}, the default site</p>"),
                ),
            };
            Ok(format!(
                "HTTP/1.1 {status}\r\n{extra}Content-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .into_bytes())
        })
    }

    #[test]
    fn finds_the_hosted_names_and_not_the_default_site() {
        let mut words: Vec<String> = (0..300).map(|i| format!("w{i}")).collect();
        words.extend(["admin".into(), "staging".into(), "www".into()]);
        let cfg = VhostConfig {
            domain: "example.test".into(),
            words,
            ..Default::default()
        };
        let got = run("/", &cfg, &server(), &AtomicBool::new(false)).unwrap();
        let hosts: Vec<&str> = got.found.iter().map(|v| v.host.as_str()).collect();
        assert_eq!(hosts, vec!["admin.example.test", "staging.example.test"]);
        assert_eq!(
            got.found[1].location.as_deref(),
            Some("https://sso.example.test/")
        );
        // The two hits are checked, together or one by one.
        assert!((306..=307).contains(&got.sent), "{}", got.sent);
    }

    /// A firewall that answers every name with 403 after 50 requests.
    #[test]
    fn a_server_that_starts_to_block_hosts_no_names() {
        let (inner, count) = (server(), AtomicUsize::new(0));
        let send: Sender = Arc::new(move |req: &[u8]| {
            if count.fetch_add(1, Ordering::SeqCst) < 50 {
                inner(req)
            } else {
                Ok(b"HTTP/1.1 403 Forbidden\r\n\r\nblocked".to_vec())
            }
        });
        let cfg = VhostConfig {
            domain: "example.test".into(),
            words: (0..300).map(|i| format!("w{i}")).collect(),
            ..Default::default()
        };
        let got = run("/", &cfg, &send, &AtomicBool::new(false)).unwrap();
        assert!(got.found.is_empty(), "{} names", got.found.len());
        assert!(got.stopped.unwrap().contains("status 403 now"));
        assert!(got.sent < 300, "{}", got.sent);
    }

    #[test]
    fn a_default_page_that_changes_each_time_is_still_recognised() {
        let n = Arc::new(AtomicUsize::new(0));
        let send: Sender = Arc::new(move |req: &[u8]| {
            let host = host_of(req);
            let i = n.fetch_add(1, Ordering::SeqCst);
            let body = if host == "intranet.example.test" {
                "<html><h1>Intranet</h1><ul><li>HR</li><li>Payroll</li><li>Wiki</li><li>Tickets</li></ul></html>".to_string()
            } else {
                format!("<p>Request id {i} served at {}</p>", 1000 + i * 7)
            };
            Ok(format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .into_bytes())
        });
        let mut words: Vec<String> = (0..200).map(|i| format!("w{i}")).collect();
        words.push("intranet".into());
        let cfg = VhostConfig {
            domain: "example.test".into(),
            words,
            ..Default::default()
        };
        let got = run("/", &cfg, &send, &AtomicBool::new(false)).unwrap();
        let hosts: Vec<&str> = got.found.iter().map(|v| v.host.as_str()).collect();
        assert_eq!(hosts, vec!["intranet.example.test"]);
    }

    #[test]
    fn caps_and_domains() {
        let cfg = VhostConfig {
            domain: "example.test".into(),
            words: (0..50).map(|i| format!("w{i}")).collect(),
            threads: 1,
            max_requests: 10,
            ..Default::default()
        };
        let got = run("/", &cfg, &server(), &AtomicBool::new(false)).unwrap();
        assert_eq!(got.sent, 10);
        assert!(got.stopped.unwrap().contains("cap"));
        assert_eq!(
            domain_of("www.shop.example.test").as_deref(),
            Some("shop.example.test")
        );
        assert_eq!(domain_of("example.test").as_deref(), Some("example.test"));
        assert_eq!(domain_of("10.0.0.1"), None);
        assert!(
            run(
                "/",
                &VhostConfig::default(),
                &server(),
                &AtomicBool::new(false)
            )
            .is_err()
        );
        assert!(default_vhost_words().len() >= 5000);
    }
}
