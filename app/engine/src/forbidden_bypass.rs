//! 401/403 bypass testing, in the manner of Burp's 403 Bypasser extension
//! and byp4xx: a forbidden page is asked for again with path spellings
//! (`/%2e/admin`, `/admin/.`, `//admin//`, `/admin;/`, case changes),
//! override headers (`X-Original-URL`, `X-Forwarded-For: 127.0.0.1`, ...)
//! and other methods, and each variant that gets a different, successful
//! answer is reported.
//!
//! Shared by `webprobe-headless bypass`, the `bypass_forbidden` agent tool
//! and the desktop's "Try 403 bypasses" site-map action.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::discovery::Sender;

/// One request variant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Variant {
    pub label: String,
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct Bypass {
    pub technique: String,
    pub status: u16,
    pub length: usize,
    #[serde(skip)]
    pub request: Vec<u8>,
    #[serde(skip)]
    pub response: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct BypassRun {
    pub baseline_status: u16,
    pub found: Vec<Bypass>,
    pub sent: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BypassError(pub String);

impl std::fmt::Display for BypassError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// The variants for `path` (absolute, may carry a query).
pub fn variants(path: &str) -> Vec<Variant> {
    let (p, q) = match path.split_once('?') {
        Some((p, q)) => (p.to_string(), format!("?{q}")),
        None => (path.to_string(), String::new()),
    };
    let trimmed = p.trim_end_matches('/');
    let trimmed = if trimmed.is_empty() { "/" } else { trimmed };
    let (dir, last) = match trimmed.rsplit_once('/') {
        Some((d, l)) => (d.to_string(), l.to_string()),
        None => (String::new(), trimmed.to_string()),
    };
    let get = |label: &str, path: String| Variant {
        label: label.to_string(),
        method: "GET".into(),
        path,
        headers: Vec::new(),
    };
    let mut v = Vec::new();
    // Path spellings.
    let spell: Vec<(&str, String)> = vec![
        ("trailing slash", format!("{trimmed}/{q}")),
        ("trailing /.", format!("{trimmed}/.{q}")),
        (
            "double slashes",
            format!("/{}//{q}", trimmed.trim_start_matches('/')),
        ),
        ("leading //", format!("/{trimmed}{q}")),
        ("/./ before the name", format!("{dir}/./{last}{q}")),
        ("/%2e/ before the name", format!("{dir}/%2e/{last}{q}")),
        (
            "encoded name start",
            format!(
                "{dir}/%{:02X}{}{q}",
                last.bytes().next().unwrap_or(b'a'),
                last.get(1..).unwrap_or("")
            ),
        ),
        ("..; segment", format!("{dir}/..;/{last}{q}")),
        (";/ suffix", format!("{trimmed};/{q}")),
        ("%20 suffix", format!("{trimmed}%20{q}")),
        ("%09 suffix", format!("{trimmed}%09{q}")),
        (
            "? suffix",
            format!("{trimmed}?{}", q.trim_start_matches('?')),
        ),
        ("# suffix", format!("{trimmed}%23{q}")),
        (".json suffix", format!("{trimmed}.json{q}")),
        ("/* suffix", format!("{trimmed}/*{q}")),
        ("upper case", format!("{dir}/{}{q}", last.to_uppercase())),
        (
            "%2f before the name",
            if dir.is_empty() {
                format!("/%2f{last}{q}")
            } else {
                format!("{dir}%2f{last}{q}")
            },
        ),
    ];
    let mut seen = std::collections::BTreeSet::new();
    seen.insert(path.to_string());
    for (label, pth) in spell {
        if pth.starts_with('/') && seen.insert(pth.clone()) {
            v.push(get(label, pth));
        }
    }
    // Override headers.
    let h = |label: &str, path: &str, hs: &[(&str, &str)]| Variant {
        label: label.to_string(),
        method: "GET".into(),
        path: path.to_string(),
        headers: hs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
    };
    v.push(h(
        "X-Original-URL",
        &format!("/{q}"),
        &[("X-Original-URL", &p)],
    ));
    v.push(h(
        "X-Rewrite-URL",
        &format!("/{q}"),
        &[("X-Rewrite-URL", &p)],
    ));
    for (name, value) in [
        ("X-Forwarded-For", "127.0.0.1"),
        ("X-Real-IP", "127.0.0.1"),
        ("X-Originating-IP", "127.0.0.1"),
        ("X-Remote-IP", "127.0.0.1"),
        ("X-Remote-Addr", "127.0.0.1"),
        ("X-Client-IP", "127.0.0.1"),
        ("True-Client-IP", "127.0.0.1"),
        ("Forwarded", "for=127.0.0.1"),
        ("X-Forwarded-Host", "localhost"),
        ("X-Host", "localhost"),
        ("X-Custom-IP-Authorization", "127.0.0.1"),
        ("Referer", "/"),
    ] {
        v.push(h(&format!("{name}: {value}"), path, &[(name, value)]));
    }
    // Methods.
    for m in ["POST", "HEAD", "OPTIONS", "PUT", "PATCH", "TRACE"] {
        v.push(Variant {
            label: format!("method {m}"),
            method: m.into(),
            path: path.to_string(),
            headers: if m == "POST" || m == "PUT" || m == "PATCH" {
                vec![("Content-Length".into(), "0".into())]
            } else {
                Vec::new()
            },
        });
    }
    v.push(h(
        "X-HTTP-Method-Override: GET on POST",
        path,
        &[("X-HTTP-Method-Override", "GET"), ("Content-Length", "0")],
    ));
    if let Some(last) = v.last_mut() {
        last.method = "POST".into();
    }
    v
}

fn build(authority: &str, base_headers: &[(String, String)], v: &Variant) -> Vec<u8> {
    let mut out = format!("{} {} HTTP/1.1\r\nHost: {authority}\r\n", v.method, v.path);
    for (k, val) in base_headers {
        if !v.headers.iter().any(|(n, _)| n.eq_ignore_ascii_case(k)) {
            out.push_str(&format!("{k}: {val}\r\n"));
        }
    }
    for (k, val) in &v.headers {
        out.push_str(&format!("{k}: {val}\r\n"));
    }
    out.push_str("Connection: close\r\n\r\n");
    out.into_bytes()
}

fn status_len(resp: &[u8]) -> (u16, usize) {
    let line = resp.split(|b| *b == b'\n').next().unwrap_or(&[]);
    let status = String::from_utf8_lossy(line)
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let head = webprobe_support::util::find_head_end(resp).unwrap_or(resp.len());
    (status, resp.len() - head)
}

/// Try the variants of `path` on the server `send` reaches. `extra` are
/// headers every request carries (a session cookie, say).
pub fn run(
    authority: &str,
    path: &str,
    extra: &[(String, String)],
    send: &Sender,
    stop: &AtomicBool,
) -> Result<BypassRun, BypassError> {
    let mut base_headers = vec![(
        "User-Agent".to_string(),
        "Mozilla/5.0 (WebProbe)".to_string(),
    )];
    base_headers.extend(extra.iter().cloned());
    let base = Variant {
        label: "baseline".into(),
        method: "GET".into(),
        path: path.to_string(),
        headers: Vec::new(),
    };
    let resp = send(&build(authority, &base_headers, &base))
        .map_err(|e| BypassError(format!("baseline request failed: {e}")))?;
    let (bstatus, blen) = status_len(&resp);
    // A made-up path shows what "not found" looks like, so a variant that
    // only reaches a generic page is not taken for a bypass.
    let nf = Variant {
        path: format!(
            "/wp{}notfound",
            webprobe_support::util::now_secs() % 100_000
        ),
        ..base.clone()
    };
    let nf = send(&build(authority, &base_headers, &nf))
        .map(|r| status_len(&r))
        .unwrap_or((0, 0));
    let list = variants(path);
    let next = AtomicUsize::new(0);
    let sent = AtomicUsize::new(2);
    let found = webprobe_support::sync::Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| {
                let _tool = crate::net::tool_scope("Target");
                loop {
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    let i = next.fetch_add(1, Ordering::SeqCst);
                    let Some(v) = list.get(i) else { break };
                    let req = build(authority, &base_headers, v);
                    sent.fetch_add(1, Ordering::SeqCst);
                    let Ok(resp) = send(&req) else { continue };
                    let (status, len) = status_len(&resp);
                    let success =
                        (200..300).contains(&status) && v.method != "OPTIONS" && v.method != "HEAD";
                    let differs = status != bstatus || len.abs_diff(blen) > blen / 10 + 16;
                    let generic = status == nf.0 && len.abs_diff(nf.1) <= nf.1 / 20 + 16;
                    if success && differs && !generic {
                        found.lock().push(Bypass {
                            technique: v.label.clone(),
                            status,
                            length: len,
                            request: req,
                            response: resp,
                        });
                    }
                }
            });
        }
    });
    let mut found = found.into_inner();
    found.sort_by(|a, b| a.technique.cmp(&b.technique));
    Ok(BypassRun {
        baseline_status: bstatus,
        found,
        sent: sent.load(Ordering::SeqCst),
    })
}

/// [`run`] for `url` over the engine's upstream stack.
pub fn run_on(
    shared: std::sync::Arc<crate::net::Shared>,
    url: &str,
    extra: &[(String, String)],
    stop: &AtomicBool,
) -> Result<BypassRun, BypassError> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| BypassError(format!("not a URL: {url}")))?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (https, host, port, _) = crate::discovery::parse_origin(&format!("{scheme}://{authority}"))
        .ok_or_else(|| BypassError(format!("not a URL: {url}")))?;
    let send = crate::discovery::sender_for(shared, https, host, port);
    run(authority, path, extra, &send, stop)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn line(req: &[u8]) -> (String, String) {
        let t = String::from_utf8_lossy(req);
        let mut it = t.split_whitespace();
        (
            it.next().unwrap_or("").to_string(),
            it.next().unwrap_or("").to_string(),
        )
    }

    /// /admin is forbidden, but a front end that matches the path exactly
    /// lets `/admin/.` through, and the app trusts X-Original-URL.
    fn server() -> Sender {
        Arc::new(|req: &[u8]| {
            let text = String::from_utf8_lossy(req).to_string();
            let (_, path) = line(req);
            let orig = text
                .lines()
                .find_map(|l| l.strip_prefix("X-Original-URL: ").map(str::to_string));
            let (status, body) = if path == "/admin" || path == "/admin/" {
                ("403 Forbidden", "forbidden".to_string())
            } else if path == "/admin/." || orig.as_deref() == Some("/admin") {
                ("200 OK", "<h1>Admin panel</h1><p>users: 42</p>".to_string())
            } else {
                ("404 Not Found", "not found".to_string())
            };
            Ok(format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .into_bytes())
        })
    }

    #[test]
    fn finds_the_bypasses_and_nothing_else() {
        let got = run("h", "/admin", &[], &server(), &AtomicBool::new(false)).unwrap();
        assert_eq!(got.baseline_status, 403);
        let t: Vec<&str> = got.found.iter().map(|b| b.technique.as_str()).collect();
        assert_eq!(t, vec!["X-Original-URL", "trailing /."], "{t:?}");
        assert_eq!(got.sent, 2 + variants("/admin").len());
    }

    #[test]
    fn variants_cover_paths_headers_and_methods() {
        let v = variants("/api/admin?x=1");
        let paths: Vec<&str> = v.iter().map(|v| v.path.as_str()).collect();
        for p in [
            "/api/admin/.?x=1",
            "/api/%2e/admin?x=1",
            "/api/..;/admin?x=1",
            "/api/ADMIN?x=1",
            "//api/admin?x=1",
        ] {
            assert!(paths.contains(&p), "{p} in {paths:?}");
        }
        assert!(v.iter().any(|v| {
            v.headers
                .iter()
                .any(|(k, val)| k == "X-Original-URL" && val == "/api/admin")
        }));
        assert!(v.iter().any(|v| v.method == "TRACE"));
        let names: std::collections::BTreeSet<&str> = v.iter().map(|v| v.label.as_str()).collect();
        assert_eq!(names.len(), v.len(), "labels are unique");
    }
}
