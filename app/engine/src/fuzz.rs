//! Keyword fuzzing in the manner of ffuf: every `FUZZ` in a request
//! template (path, query, headers, body) is replaced by each word, the
//! requests go out in parallel, and answers are kept or dropped by status,
//! size, words, lines or a regular expression. Auto-calibration sends a few
//! nonsense words first and drops answers shaped like theirs.
//!
//! Shared by `webprobe-headless fuzz` and the `fuzz` agent tool; the
//! desktop's Intruder covers the same ground with its own interface.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::steady::{Budget, Control, Sender, Steady, status_of};

pub const KEYWORD: &str = "FUZZ";

#[derive(Clone, Debug, Default)]
pub struct Filters {
    /// Keep only these statuses (ffuf -mc); empty keeps all but 404.
    pub match_status: Vec<u16>,
    pub filter_status: Vec<u16>,
    pub filter_size: Vec<usize>,
    pub filter_words: Vec<usize>,
    pub filter_lines: Vec<usize>,
    /// Keep only answers matching this regular expression (ffuf -mr).
    pub match_regex: Option<String>,
    /// Drop answers matching this one (ffuf -fr).
    pub filter_regex: Option<String>,
}

#[derive(Clone, Debug)]
pub struct FuzzConfig {
    pub words: Vec<String>,
    pub threads: usize,
    /// Most requests per second; 0 means no limit.
    pub rate_limit: u32,
    pub max_requests: usize,
    pub filters: Filters,
    /// ffuf -ac.
    pub auto_calibrate: bool,
}

impl Default for FuzzConfig {
    fn default() -> Self {
        Self {
            words: Vec::new(),
            threads: 40,
            rate_limit: 0,
            max_requests: 0,
            filters: Filters::default(),
            auto_calibrate: false,
        }
    }
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct FuzzHit {
    pub word: String,
    pub status: u16,
    pub size: usize,
    pub words: usize,
    pub lines: usize,
    pub millis: u64,
    #[serde(skip)]
    pub response: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct FuzzRun {
    pub hits: Vec<FuzzHit>,
    pub sent: usize,
    /// Requests that got no answer.
    pub failed: usize,
    pub stopped: Option<String>,
    /// What auto-calibration decided to drop, if it ran.
    pub calibrated: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FuzzError(pub String);

impl std::fmt::Display for FuzzError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Measure {
    status: u16,
    size: usize,
    words: usize,
    lines: usize,
}

fn measure(resp: &[u8]) -> Measure {
    let head = webprobe_support::util::find_head_end(resp).unwrap_or(resp.len());
    let body = String::from_utf8_lossy(&resp[head..]);
    Measure {
        status: status_of(resp),
        size: resp.len() - head,
        words: body.split_whitespace().count(),
        lines: body.lines().count(),
    }
}

fn url_encode_path(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~/!$&'()*+,;=:@%".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `template` with each `FUZZ` replaced by `word`: percent-encoded in the
/// request line, as it is elsewhere; Content-Length is fixed.
pub fn render(template: &[u8], word: &str) -> Vec<u8> {
    let text = String::from_utf8_lossy(template);
    let (first, rest) = text.split_once("\r\n").unwrap_or((&text, ""));
    let first = first.replace(KEYWORD, &url_encode_path(word));
    let rest = rest.replace(KEYWORD, word);
    let out = format!("{first}\r\n{rest}").into_bytes();
    webprobe_support::util::update_content_length(&out)
}

/// A template from ffuf-style parts.
pub fn template_from(
    url: &str,
    method: &str,
    headers: &[String],
    data: Option<&str>,
) -> Result<(String, Vec<u8>), FuzzError> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| FuzzError(format!("not a URL: {url}")))?;
    let rest = rest.split('#').next().unwrap_or(rest);
    let (authority, target) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
    let slash = if target.starts_with('/') { "" } else { "/" };
    let path = format!("{slash}{target}");
    if authority.contains(KEYWORD) {
        return Err(FuzzError(
            "FUZZ in the host name is not supported; put it in a Host header with -H".into(),
        ));
    }
    let mut lines = vec![format!("{method} {path} HTTP/1.1")];
    let has = |n: &str| {
        headers.iter().any(|h| {
            h.split_once(':')
                .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case(n))
        })
    };
    if !has("host") {
        lines.push(format!("Host: {authority}"));
    }
    if !has("user-agent") {
        lines.push("User-Agent: Mozilla/5.0 (WebProbe)".into());
    }
    lines.extend(headers.iter().cloned());
    if let Some(d) = data {
        if !has("content-type") {
            lines.push("Content-Type: application/x-www-form-urlencoded".into());
        }
        lines.push(format!("Content-Length: {}", d.len()));
    }
    lines.push("Connection: close".into());
    let mut out = lines.join("\r\n").into_bytes();
    out.extend_from_slice(b"\r\n\r\n");
    if let Some(d) = data {
        out.extend_from_slice(d.as_bytes());
    }
    Ok((format!("{scheme}://{authority}"), out))
}

struct Compiled {
    f: Filters,
    mr: Option<regex::Regex>,
    fr: Option<regex::Regex>,
}

impl Compiled {
    fn new(f: &Filters) -> Result<Self, FuzzError> {
        let re = |p: &Option<String>| -> Result<Option<regex::Regex>, FuzzError> {
            p.as_deref()
                .map(|p| regex::Regex::new(p).map_err(|e| FuzzError(format!("bad regex {p}: {e}"))))
                .transpose()
        };
        Ok(Self {
            mr: re(&f.match_regex)?,
            fr: re(&f.filter_regex)?,
            f: f.clone(),
        })
    }

    fn keep(&self, m: Measure, resp: &[u8]) -> bool {
        let f = &self.f;
        if m.status == 0 {
            return false;
        }
        if f.match_status.is_empty() {
            if m.status == 404 {
                return false;
            }
        } else if !f.match_status.contains(&m.status) {
            return false;
        }
        if f.filter_status.contains(&m.status)
            || f.filter_size.contains(&m.size)
            || f.filter_words.contains(&m.words)
            || f.filter_lines.contains(&m.lines)
        {
            return false;
        }
        if self.mr.is_some() || self.fr.is_some() {
            let text = String::from_utf8_lossy(resp);
            if self.mr.as_ref().is_some_and(|r| !r.is_match(&text)) {
                return false;
            }
            if self.fr.as_ref().is_some_and(|r| r.is_match(&text)) {
                return false;
            }
        }
        true
    }
}

/// Fuzz `template` (a raw request with `FUZZ` marks) over `send`.
pub fn run(
    template: &[u8],
    cfg: &FuzzConfig,
    send: &Sender,
    stop: &AtomicBool,
) -> Result<FuzzRun, FuzzError> {
    if !String::from_utf8_lossy(template).contains(KEYWORD) {
        return Err(FuzzError("the request has no FUZZ keyword".into()));
    }
    let mut filters = Compiled::new(&cfg.filters)?;
    let sent = AtomicUsize::new(0);
    let on = Budget {
        stop,
        sent: &sent,
        max: cfg.max_requests,
    };
    let steady = Steady::new(send.clone(), &cfg.filters.match_status);
    let ask = |word: &str| {
        let taken = on.take();
        taken.then(|| steady.ask(&render(template, word), on))?
    };
    let salt = webprobe_support::util::now_secs() % 1_000_000;
    // What a word that means nothing gets: hits with another status are
    // checked against it.
    let nonsense = format!("wpcal{salt}");
    let nonsense_answer = ask(&nonsense);
    let usual = nonsense_answer.as_ref().map(|a| status_of(&a.resp));
    if let Some(status) = usual {
        let known = render(template, &nonsense);
        steady.set_control(Control {
            request: Box::new(move || known.clone()),
            status,
            same: Box::new(move |resp| status_of(resp) == status),
        });
    }
    let mut calibrated = None;
    if cfg.auto_calibrate {
        // ffuf's calibration words: random strings of a few shapes.
        let probes = [
            format!("wpcal{salt}x9q7z3k1v5"),
            format!(".wpcal{salt}"),
            format!("wpcal{salt}/wpcal"),
        ];
        let mut sizes = Vec::new();
        let mut words = Vec::new();
        let answers = probes.iter().filter_map(|p| ask(p));
        for answer in nonsense_answer.into_iter().chain(answers) {
            let m = measure(&answer.resp);
            sizes.push(m.size);
            words.push(m.words);
        }
        // A size the nonsense words share is a soft "not found"; when sizes
        // move with the word, the word count usually does not.
        let mut notes = Vec::new();
        let mut uniq = |v: &[usize], into: &mut Vec<usize>, what: &str| {
            let mut v = v.to_vec();
            v.sort_unstable();
            v.dedup();
            if !v.is_empty() && v.len() <= 2 {
                into.extend(v.iter().copied());
                notes.push(format!(
                    "{what} {}",
                    v.iter()
                        .map(|x| x.to_string())
                        .collect::<Vec<_>>()
                        .join(",")
                ));
            }
        };
        let mut fs = Vec::new();
        uniq(&sizes, &mut fs, "size");
        if fs.is_empty() {
            let mut fw = Vec::new();
            uniq(&words, &mut fw, "words");
            filters.f.filter_words.extend(fw);
        } else {
            filters.f.filter_size.extend(fs);
        }
        calibrated = Some(if notes.is_empty() {
            "no common shape".into()
        } else {
            format!("filtering {}", notes[0])
        });
    }
    let pace = std::sync::Mutex::new(std::time::Instant::now());
    let step = (cfg.rate_limit > 0)
        .then(|| std::time::Duration::from_secs_f64(1.0 / f64::from(cfg.rate_limit)));
    let next = AtomicUsize::new(0);
    let capped = AtomicBool::new(false);
    let hits = webprobe_support::sync::Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for _ in 0..cfg.threads.clamp(1, 512).min(cfg.words.len().max(1)) {
            s.spawn(|| {
                let _tool = crate::net::tool_scope("Intruder");
                loop {
                    if stop.load(Ordering::Relaxed) || steady.halted() {
                        break;
                    }
                    let i = next.fetch_add(1, Ordering::SeqCst);
                    let Some(word) = cfg.words.get(i) else { break };
                    let n = sent.fetch_add(1, Ordering::SeqCst);
                    if cfg.max_requests != 0 && n >= cfg.max_requests {
                        sent.fetch_sub(1, Ordering::SeqCst);
                        capped.store(true, Ordering::SeqCst);
                        stop.store(true, Ordering::SeqCst);
                        break;
                    }
                    if let Some(step) = step {
                        let slot = {
                            let mut p = pace.lock().unwrap_or_else(|e| e.into_inner());
                            let now = std::time::Instant::now();
                            let slot = (*p).max(now);
                            *p = slot + step;
                            slot
                        };
                        while std::time::Instant::now() < slot {
                            std::thread::park_timeout(slot - std::time::Instant::now());
                        }
                    }
                    let counts = |resp: &[u8]| {
                        let m = measure(resp);
                        Some(m.status) != usual && filters.keep(m, resp)
                    };
                    let Some(answer) = steady.sure(&render(template, word), on, &counts) else {
                        continue;
                    };
                    let (resp, took) = (answer.resp, answer.took);
                    let m = measure(&resp);
                    if filters.keep(m, &resp) {
                        hits.lock().push(FuzzHit {
                            word: word.clone(),
                            status: m.status,
                            size: m.size,
                            words: m.words,
                            lines: m.lines,
                            millis: took.as_millis() as u64,
                            response: resp,
                        });
                    }
                }
            });
        }
    });
    if let Some(why) = steady.unanswered() {
        return Err(FuzzError(why));
    }
    let mut hits = hits.into_inner();
    hits.sort_by(|a, b| a.word.cmp(&b.word));
    let stopped = if capped.load(Ordering::SeqCst) {
        Some(format!("Request cap of {} reached", cfg.max_requests))
    } else if let Some(why) = steady.why() {
        Some(why)
    } else if stop.load(Ordering::SeqCst) {
        Some("Stopped".into())
    } else {
        None
    };
    Ok(FuzzRun {
        hits,
        sent: sent.load(Ordering::SeqCst),
        failed: steady.failed(),
        stopped,
        calibrated,
    })
}

/// [`run`] against `origin` over the engine's upstream stack.
pub fn run_on(
    shared: std::sync::Arc<crate::net::Shared>,
    origin: &str,
    template: &[u8],
    cfg: &FuzzConfig,
    stop: &AtomicBool,
) -> Result<FuzzRun, FuzzError> {
    let (https, host, port, _) = crate::discovery::parse_origin(origin)
        .ok_or_else(|| FuzzError(format!("not an origin: {origin}")))?;
    let send = crate::discovery::sender_for(shared, https, host, port);
    run(template, cfg, &send, stop)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn target(req: &[u8]) -> String {
        String::from_utf8_lossy(req)
            .split_whitespace()
            .nth(1)
            .unwrap_or("")
            .to_string()
    }

    /// Soft 404s: every unknown path gets a 200 "not found" page echoing it.
    fn app() -> Sender {
        Arc::new(|req: &[u8]| {
            let t = target(req);
            let (status, body) = match t.as_str() {
                "/admin" => (
                    "200 OK",
                    "<h1>Admin</h1><p>panel</p><p>users</p>".to_string(),
                ),
                "/old" => ("301 Moved", String::new()),
                _ => ("200 OK", format!("<p>Sorry, {t} was not found</p>")),
            };
            Ok(format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .into_bytes())
        })
    }

    fn words() -> Vec<String> {
        let mut w: Vec<String> = (0..100).map(|i| format!("w{i}")).collect();
        w.extend(["admin".into(), "old".into()]);
        w
    }

    #[test]
    fn auto_calibration_drops_soft_404s() {
        let (_, t) = template_from("http://h/FUZZ", "GET", &[], None).unwrap();
        let cfg = FuzzConfig {
            words: words(),
            auto_calibrate: true,
            ..Default::default()
        };
        let got = run(&t, &cfg, &app(), &AtomicBool::new(false)).unwrap();
        let w: Vec<&str> = got.hits.iter().map(|h| h.word.as_str()).collect();
        assert_eq!(w, vec!["admin", "old"], "{:?}", got.calibrated);
        assert!(got.calibrated.unwrap().starts_with("filtering words"));
    }

    #[test]
    fn filters_and_matchers() {
        let (_, t) = template_from("http://h/FUZZ", "GET", &[], None).unwrap();
        let cfg = FuzzConfig {
            words: words(),
            filters: Filters {
                match_status: vec![301],
                ..Default::default()
            },
            ..Default::default()
        };
        let got = run(&t, &cfg, &app(), &AtomicBool::new(false)).unwrap();
        assert_eq!(got.hits.len(), 1);
        assert_eq!(got.hits[0].word, "old");
        let cfg = FuzzConfig {
            words: words(),
            filters: Filters {
                match_regex: Some("(?i)admin".into()),
                ..Default::default()
            },
            ..Default::default()
        };
        let got = run(&t, &cfg, &app(), &AtomicBool::new(false)).unwrap();
        assert_eq!(got.hits.len(), 1);
        // The words, and one that means nothing before them.
        assert_eq!(got.sent, 103);
    }

    #[test]
    fn a_refusing_and_a_dead_server_give_a_reason_and_no_hits() {
        let (_, t) = template_from("http://h/FUZZ", "GET", &[], None).unwrap();
        let cfg = FuzzConfig {
            words: words(),
            ..Default::default()
        };
        let count = AtomicUsize::new(0);
        let limited: Sender = Arc::new(move |_: &[u8]| {
            let head = if count.fetch_add(1, Ordering::SeqCst) < 20 {
                "404 Not Found"
            } else {
                "429 Too Many Requests\r\nRetry-After: 0"
            };
            Ok(format!("HTTP/1.1 {head}\r\n\r\n").into_bytes())
        });
        let got = run(&t, &cfg, &limited, &AtomicBool::new(false)).unwrap();
        assert!(got.hits.is_empty(), "{} hits", got.hits.len());
        assert!(got.stopped.unwrap().contains("429"));

        let dead: Sender =
            Arc::new(|_: &[u8]| Err(crate::steady::SendFailed("connection refused".into())));
        let why = run(&t, &cfg, &dead, &AtomicBool::new(false)).unwrap_err();
        assert!(why.0.contains("connection refused"), "{why}");
    }

    #[test]
    fn templates_render_everywhere() {
        let (origin, t) = template_from(
            "https://h:8443/api?q=FUZZ",
            "POST",
            &["X-Test: FUZZ".into()],
            Some("name=FUZZ"),
        )
        .unwrap();
        assert_eq!(origin, "https://h:8443");
        let r = String::from_utf8(render(&t, "a b")).unwrap();
        assert!(r.starts_with("POST /api?q=a%20b HTTP/1.1\r\n"), "{r}");
        assert!(r.contains("\r\nX-Test: a b\r\n"), "{r}");
        assert!(r.ends_with("\r\n\r\nname=a b"), "{r}");
        assert!(r.contains("Content-Length: 8"), "{r}");
        assert!(template_from("http://FUZZ.h/", "GET", &[], None).is_err());
        // #1862: a URL with a query and no path, and one with a fragment.
        for (url, line) in [
            ("http://h?q=FUZZ", "GET /?q=FUZZ HTTP/1.1\r\nHost: h\r\n"),
            ("http://h/FUZZ#top", "GET /FUZZ HTTP/1.1\r\nHost: h\r\n"),
            ("http://h", "GET / HTTP/1.1\r\nHost: h\r\n"),
        ] {
            let (origin, t) = template_from(url, "GET", &[], None).unwrap();
            assert_eq!(origin, "http://h");
            assert!(t.starts_with(line.as_bytes()), "{url}");
        }
        assert!(
            run(
                b"GET / HTTP/1.1\r\n\r\n",
                &FuzzConfig::default(),
                &app(),
                &AtomicBool::new(false)
            )
            .is_err()
        );
    }
}
