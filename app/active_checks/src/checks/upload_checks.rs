//! File upload checks (WebProbe extra techniques for Burp's issue types,
//! run only with "WebProbe extra checks" on).
//!
//! A multipart request with a file part is resent with a file of our own,
//! and the stored copy is fetched from the location the answer names:
//!
//! - Cross-site scripting (stored): an `.html` file (then `.hTmL`, `.svg`
//!   and `.htm`, for case-sensitive blocklists) whose stored copy comes back
//!   with its script, as HTML or SVG and not as an attachment.
//! - PHP code injection: a `.php` file (then other endings that PHP servers
//!   run, for blocklists) that prints the product of two numbers; the stored
//!   copy comes back with the product, so the server ran it.
//! - File path traversal: a file named `../<random>.txt` whose content is
//!   then served from the parent of the location the answer names.
//! - SSI injection: a `.shtml` page whose include runs a lookup of a
//!   Collaborator name, fetched so the server parses it. Only the lookup
//!   proves it, so it is sent only with the Collaborator.

use super::*;

pub struct UploadedFile;

/// The Collaborator slot of the uploaded include page.
const INCLUDE_SLOT: &str = "#req:upload-ssi";

/// An id for the include page, where `req` uploads a file.
pub(super) fn slots(req: &[u8], config: &crate::scan_config::ScanConfig) -> Vec<String> {
    let wanted = config.check_enabled(UploadedFile.id())
        && config.issue_allowed("SSI injection", true)
        && with_file(&String::from_utf8_lossy(req), "x", None, "x").is_some();
    wanted
        .then(|| INCLUDE_SLOT.to_string())
        .into_iter()
        .collect()
}

/// Send the request with its file part replaced, the declared type first and
/// then `own_type`, until the answer says where the file went. None when a
/// request could not be sent.
fn upload(
    cx: &ScanCtx,
    rec: &Recorder,
    name: &str,
    own_type: &str,
    content: &str,
) -> Option<Option<String>> {
    for declared in [None, Some(own_type)] {
        let up = with_file(&cx.req, name, declared, content)?;
        let resp = rec.send(cx, name, up.as_bytes())?;
        if let Some(loc) = stored_location(&resp, name) {
            return Some(Some(loc));
        }
    }
    Some(None)
}

/// The endings tried for a PHP file: the usual one, then those a list of
/// forbidden endings may lack.
const PHP_ENDINGS: [&str; 5] = ["php", "phtml", "pHp", "php5", "phar"];

/// Upload a PHP file that prints a product, and load it.
fn php_file(cx: &ScanCtx, rec: &Recorder) {
    for ext in PHP_ENDINGS {
        if cx.stopped() {
            return;
        }
        let marker = format!("zq{}", rnd_letters(10));
        let name = format!("{marker}.{ext}");
        let (a, b) = {
            use rand::Rng;
            let mut rng = rand::thread_rng();
            (
                rng.gen_range(1000..10_000u32),
                rng.gen_range(1000..10_000u32),
            )
        };
        let content = format!("<?php echo \"{marker}\".({a}*{b}).\"{marker}\"; ?>");
        let Some(loc) = upload(cx, rec, &name, "application/x-php", &content) else {
            return;
        };
        let Some(loc) = loc else { continue };
        let Some(get) = get_of(&cx.req, &resolve_location(&cx.req, &loc)) else {
            continue;
        };
        let key = format!("{name} fetch");
        let Some(served) = rec.send(cx, &key, get.as_bytes()) else {
            return;
        };
        let printed = format!("{marker}{}{marker}", a * b);
        if !String::from_utf8_lossy(status_body(&served).1).contains(&printed) {
            continue;
        }
        let detail = format!(
            "The server runs PHP files that are uploaded to it. A file named <b>{}</b> that prints the product of {a} and {b} was uploaded, the response named its location <b>{}</b>, and that URL returned the product, {}. An attacker who can upload a file can run any code on the server. Keep uploads outside the directories whose files the server runs, give them names and endings of your own, and accept only the types you need. The test file does nothing else and is still on the server: delete it.",
            util::html_encode(&name),
            util::html_encode(&loc),
            a * b,
        );
        let mut i = mk("high", "PHP code injection", &cx.entry, detail);
        i.confidence = "Certain".into();
        cx.report(vec![
            i.with_evidence(evidence([rec.last(&name), rec.last(&key)])),
        ]);
        return;
    }
}

/// Upload a page with an include that calls the Collaborator, and load it.
/// The issue waits for the call.
fn include_page(cx: &ScanCtx, rec: &Recorder) {
    let Some((_, token, host)) = cx.oob.iter().find(|(slot, ..)| slot == INCLUDE_SLOT) else {
        return;
    };
    let name = format!("zq{}.shtml", rnd_letters(10));
    let content =
        format!("<html><body><!--#exec cmd=\"nslookup -q=cname {host}\" --></body></html>");
    let Some(loc) = upload(cx, rec, &name, "text/html", &content) else {
        return;
    };
    let key = format!("{name} fetch");
    if let Some(get) = loc.and_then(|loc| get_of(&cx.req, &resolve_location(&cx.req, &loc))) {
        rec.send(cx, &key, get.as_bytes());
    }
    let detail = format!(
        "The server ran the command of a Server-Side Include directive in an uploaded page: it made the lookup that only that command makes. An attacker who can upload a file can run commands on the server. Turn off the exec directive, do not parse uploaded files, and do not keep the extension an upload was sent with.<br>{}",
        webprobe_collab::oob::delivery_sentence(
            "The page",
            &content,
            &format!("the uploaded file {name}"),
            "."
        )
    );
    let proof = [rec.last(&name), rec.last(&key)];
    let issue = mk("high", "SSI injection", &cx.entry, detail).with_evidence(evidence(proof));
    cx.shared.oob.register(token.clone(), Some("CNAME"), issue);
}

/// The request with its first file part replaced by `filename` and
/// `content`, or None when it has no file part.
pub(crate) fn with_file(
    req: &str,
    filename: &str,
    content_type: Option<&str>,
    content: &str,
) -> Option<String> {
    let head_end = req.find("\r\n\r\n")?;
    let head = &req[..head_end];
    let ct = head
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("content-type:"))?
        .to_string();
    let lower = ct.to_ascii_lowercase();
    if !lower.contains("multipart/form-data") {
        return None;
    }
    let b = ct[lower.find("boundary=")? + 9..]
        .trim()
        .trim_matches('"')
        .split(';')
        .next()?
        .to_string();
    let body = &req[head_end + 4..];
    let delim = format!("--{b}");
    let mut parts: Vec<String> = body.split(&delim).map(str::to_string).collect();
    let i = parts.iter().position(|p| {
        let h = p
            .split("\r\n\r\n")
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        h.contains("content-disposition") && h.contains("filename=")
    })?;
    let part_head = parts[i].split("\r\n\r\n").next()?.to_string();
    let mut lines = Vec::new();
    for l in part_head.split("\r\n") {
        let ll = l.to_ascii_lowercase();
        if ll.starts_with("content-disposition") {
            let fpos = ll.find("filename=")?;
            let rest = &l[fpos + 9..];
            let end = if let Some(r) = rest.strip_prefix('"') {
                r.find('"').map(|e| fpos + 9 + e + 2)?
            } else {
                rest.find(';').map_or(l.len(), |e| fpos + 9 + e)
            };
            lines.push(format!(
                "{}filename=\"{filename}\"{}",
                &l[..fpos],
                &l[end..]
            ));
        } else if ll.starts_with("content-type") {
            // None keeps the declared type: a server may only accept the
            // type the original file had.
            lines
                .push(content_type.map_or_else(|| l.to_string(), |t| format!("Content-Type: {t}")));
        } else {
            lines.push(l.to_string());
        }
    }
    parts[i] = format!("{}\r\n\r\n{content}\r\n", lines.join("\r\n"));
    Some(crate::scan::with_body(
        &req[..head_end + 4],
        &parts.join(&delim),
    ))
}

/// The path the answer names for the stored file: a quoted or bare token
/// that ends with `name`.
pub(crate) fn stored_location(resp: &[u8], name: &str) -> Option<String> {
    let text = String::from_utf8_lossy(resp);
    let at = text.find(name)?;
    let start = text[..at]
        .rfind(|c: char| {
            c == '"' || c == '\'' || c.is_whitespace() || c == '<' || c == '>' || c == '='
        })
        .map_or(0, |i| i + 1);
    let loc = &text[start..at + name.len()];
    loc.contains('/').then(|| loc.to_string())
}

/// `loc` as a path on the request's host: absolute URLs lose their origin,
/// relative ones resolve against the directory of `req`'s path.
pub(crate) fn resolve_location(req: &str, loc: &str) -> String {
    if let Some(i) = loc.find("://") {
        return normalise_path(loc[i + 3..].find('/').map_or("/", |j| &loc[i + 3 + j..]));
    }
    if loc.starts_with('/') {
        return normalise_path(loc);
    }
    let target = req.split_whitespace().nth(1).unwrap_or("/");
    let path = target.split(['?', '#']).next().unwrap_or("/");
    let dir = &path[..path.rfind('/').map_or(0, |i| i + 1)];
    normalise_path(&format!("{dir}{loc}"))
}

/// `path` with `.` and `..` segments resolved.
pub(crate) fn normalise_path(path: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            s => out.push(s),
        }
    }
    format!("/{}", out.join("/"))
}

/// A GET of `path` on the request's host, with its headers but no body.
fn get_of(req: &str, path: &str) -> Option<String> {
    let path = match path.find("://") {
        Some(i) => path[i + 3..].find('/').map_or("/", |j| &path[i + 3 + j..]),
        None => path,
    };
    let get = super::mass_assignment::as_get(req)?;
    let (line, rest) = get.split_once("\r\n")?;
    let version = line.rsplit(' ').next()?;
    Some(format!("GET {path} {version}\r\n{rest}"))
}

fn served_active(resp: &[u8], marker: &str) -> bool {
    let p = util::parse_http(resp);
    let status: u16 = p.status.trim().parse().unwrap_or(0);
    let ct = util::get_header(&p.headers, "content-type")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let attachment = util::get_header(&p.headers, "content-disposition")
        .is_some_and(|d| d.to_ascii_lowercase().contains("attachment"));
    (200..300).contains(&status)
        && !attachment
        && (ct.contains("html") || ct.contains("svg"))
        && String::from_utf8_lossy(&resp[p.head_len.min(resp.len())..]).contains(marker)
}

impl RequestCheck for UploadedFile {
    fn id(&self) -> &'static str {
        "active.uploaded-file"
    }
    fn issue(&self) -> &'static str {
        "Cross-site scripting (stored)"
    }
    fn scope(&self) -> Scope {
        Scope::Request
    }
    fn run(&self, cx: &ScanCtx) {
        if cx.stopped() || !crate::scan_config::run_extra_checks(&cx.shared) {
            return;
        }
        if with_file(&cx.req, "x.txt", None, "x").is_none() {
            return;
        }
        let rec = Recorder::default();
        if cx.runs("PHP code injection") {
            php_file(cx, &rec);
        }
        if cx.runs("SSI injection") && !cx.stopped() {
            include_page(cx, &rec);
        }
        if cx.runs("Cross-site scripting (stored)") {
            for (ext, ct) in [
                ("html", "text/html"),
                ("hTmL", "text/html"),
                ("svg", "image/svg+xml"),
                ("htm", "text/html"),
            ] {
                if cx.stopped() {
                    return;
                }
                let r = rnd_letters(10);
                let name = format!("zq{r}.{ext}");
                let marker = format!("zq{r}()");
                let content = if ext == "svg" {
                    format!(
                        "<svg xmlns=\"http://www.w3.org/2000/svg\"><script>{marker}</script></svg>"
                    )
                } else {
                    format!("<html><body><script>{marker}</script></body></html>")
                };
                let Some(loc) = upload(cx, &rec, &name, ct, &content) else {
                    return;
                };
                let Some(loc) = loc else {
                    continue;
                };
                let Some(get) = get_of(&cx.req, &resolve_location(&cx.req, &loc)) else {
                    continue;
                };
                let key = format!("{name} fetch");
                let Some(served) = rec.send(cx, &key, get.as_bytes()) else {
                    return;
                };
                if served_active(&served, &marker) {
                    let detail = format!(
                        "The application stores uploaded files under the name they were sent with and serves them back as active content. A file named <b>{}</b> holding a script was uploaded, the response named its location <b>{}</b>, and that URL returned the file with its script as {} content, not as a download. Script in an uploaded file runs in the application's origin for anyone who opens it.",
                        util::html_encode(&name),
                        util::html_encode(&loc),
                        if ext == "svg" { "SVG" } else { "HTML" },
                    );
                    let mut i = mk("high", "Cross-site scripting (stored)", &cx.entry, detail);
                    i.confidence = "Firm".into();
                    cx.report(vec![
                        i.with_evidence(evidence([rec.last(&name), rec.last(&key)])),
                    ]);
                    break;
                }
            }
        }
        if cx.runs("File path traversal") && !cx.stopped() {
            let r = rnd_letters(10);
            let name = format!("../zq{r}.txt");
            let content = format!("zq{r}-content");
            let Some(up) = with_file(&cx.req, &name, None, &content) else {
                return;
            };
            let Some(resp) = rec.send(cx, &name, up.as_bytes()) else {
                return;
            };
            let Some(loc) = stored_location(&resp, &name) else {
                return;
            };
            let resolved = resolve_location(&cx.req, &loc);
            let Some(get) = get_of(&cx.req, &resolved) else {
                return;
            };
            let key = format!("{name} fetch");
            let Some(served) = rec.send(cx, &key, get.as_bytes()) else {
                return;
            };
            let p = util::parse_http(&served);
            let ok = p.status.trim().starts_with('2')
                && String::from_utf8_lossy(&served[p.head_len.min(served.len())..])
                    .contains(&content);
            if ok {
                let detail = format!(
                    "The application uses the name of an uploaded file as a path. A file named <b>{}</b> was uploaded, and its content was then served from <b>{}</b>, outside the directory the application stores uploads in. An attacker can write files to other directories of the server.",
                    util::html_encode(&name),
                    util::html_encode(&resolved),
                );
                let mut i = mk("high", "File path traversal", &cx.entry, detail);
                i.confidence = "Firm".into();
                cx.report(vec![
                    i.with_evidence(evidence([rec.last(&name), rec.last(&key)])),
                ]);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REQ: &str = "POST /fu/upload HTTP/1.1\r\nHost: a\r\nContent-Type: multipart/form-data; boundary=B\r\nContent-Length: 1\r\n\r\n--B\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"notes.txt\"\r\nContent-Type: text/plain\r\n\r\nhello\r\n--B--\r\n";

    #[test]
    fn the_file_part_is_replaced() {
        let r = with_file(REQ, "zq.html", Some("text/html"), "<p>x</p>").unwrap();
        assert!(
            r.contains("filename=\"zq.html\"\r\nContent-Type: text/html\r\n\r\n<p>x</p>\r\n--B--")
        );
        assert!(!r.contains("hello"));
        let kept = with_file(REQ, "zq.html", None, "<p>x</p>").unwrap();
        assert!(kept.contains("filename=\"zq.html\"\r\nContent-Type: text/plain\r\n\r\n<p>x</p>"));
        let body = &r[r.find("\r\n\r\n").unwrap() + 4..];
        assert!(r.contains(&format!("Content-Length: {}", body.len())));
        assert!(with_file("POST / HTTP/1.1\r\nHost: a\r\n\r\nx=1", "a", None, "c").is_none());
    }

    #[test]
    fn the_location_and_its_parent_are_read() {
        let resp =
            b"HTTP/1.1 200 OK\r\n\r\n{\"location\":\"/fu/files/../zqab.txt\",\"stored\":true}";
        assert_eq!(
            stored_location(resp, "../zqab.txt").as_deref(),
            Some("/fu/files/../zqab.txt")
        );
        assert_eq!(normalise_path("/fu/files/../zqab.txt"), "/fu/zqab.txt");
        assert!(
            stored_location(b"HTTP/1.1 200 OK\r\n\r\nnot stored: zqab.txt", "zqab.txt").is_none()
        );
        let dvwa = b"HTTP/1.1 200 OK\r\n\r\n<pre>../../hackable/uploads/zqab.html succesfully uploaded!</pre>";
        let loc = stored_location(dvwa, "zqab.html").unwrap();
        assert_eq!(
            resolve_location("POST /vulnerabilities/upload/ HTTP/1.1\r\n\r\n", &loc),
            "/hackable/uploads/zqab.html"
        );
        assert_eq!(
            resolve_location("POST /a/b HTTP/1.1\r\n\r\n", "http://h:1/x/../y.txt"),
            "/y.txt"
        );
    }

    /// Audit an upload to the application at `port` with this check alone.
    fn audit(port: u16) -> std::sync::Arc<crate::net::Shared> {
        crate::test_checks();
        let shared = crate::net::Shared::in_memory();
        let mut cfg = crate::scan_config::ScanConfig::default();
        for (id, ..) in crate::scan::check_catalogue() {
            if id != UploadedFile.id() {
                cfg.disabled_checks.insert(id.into());
            }
        }
        *crate::scan_config::shared_config(&shared).lock() = cfg;
        shared
            .scan_cfg
            .extra_checks
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let req = REQ.replace("Host: a", &format!("Host: 127.0.0.1:{port}"));
        let mut e = crate::net::HistEntry {
            method: "POST".into(),
            host: "127.0.0.1".into(),
            port,
            path: "/fu/upload".into(),
            ..Default::default()
        };
        e.req_raw = req.into_bytes().into();
        let oob: Vec<_> = crate::scan::oob_slots(&shared, &e.req_raw)
            .into_iter()
            .filter(|slot| slot == INCLUDE_SLOT)
            .map(|slot| (slot, "tok0".to_string(), "tok0.oast.test".to_string()))
            .collect();
        assert_eq!(oob.len(), 1);
        crate::scan::start_active_scan(shared.clone(), e, &oob, &[]);
        shared.scan.wait_idle(None);
        shared
    }

    /// The issues found in an application that keeps files under their names,
    /// refuses the endings `refused`, and runs PHP files or shows their text.
    fn php_issues(refused: &'static [&'static str], runs: bool) -> Vec<ScanIssue> {
        let kept: std::sync::Mutex<std::collections::HashMap<String, String>> = Default::default();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = super::super::tests::lab_serve(listener, move |_, _, raw| {
            let mut kept = kept.lock().unwrap();
            let body = if let Some((_, rest)) = raw.split_once("filename=\"") {
                let (name, rest) = rest.split_once('"').unwrap();
                let content = rest.split_once("\r\n\r\n").unwrap().1;
                let content = content.split("\r\n--B").next().unwrap();
                if refused.iter().any(|ext| name.ends_with(&format!(".{ext}"))) {
                    "not allowed".to_string()
                } else {
                    kept.insert(name.to_string(), content.to_string());
                    format!("{{\"location\":\"/files/{name}\"}}")
                }
            } else {
                let path = raw.split_whitespace().nth(1).unwrap_or("");
                let name = path.rsplit('/').next().unwrap_or("");
                let text = kept.get(name).cloned().unwrap_or_default();
                match text.split('"').collect::<Vec<_>>()[..] {
                    ["<?php echo ", before, sum, after, "; ?>"] if runs => {
                        let sum = sum.trim_matches(['.', '(', ')']);
                        let (a, b) = sum.split_once('*').unwrap();
                        let product = a.parse::<u32>().unwrap() * b.parse::<u32>().unwrap();
                        format!("{before}{product}{after}")
                    }
                    _ => text,
                }
            };
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        });
        let shared = audit(port);
        let issues = shared.issues.lock();
        (issues.iter())
            .filter(|i| i.name == "PHP code injection")
            .cloned()
            .collect()
    }

    #[test]
    fn an_uploaded_php_file_that_runs_is_reported() {
        let found = php_issues(&[], true);
        assert_eq!(found.len(), 1);
        assert!(found[0].detail.contains(".php</b>"), "{}", found[0].detail);
        // A blocklist that forgot an ending.
        let found = php_issues(&["php"], true);
        assert_eq!(found.len(), 1);
        assert!(
            found[0].detail.contains(".phtml</b>"),
            "{}",
            found[0].detail
        );
        // Kept and shown as text, or refused: nothing ran.
        assert!(php_issues(&[], false).is_empty());
        assert!(php_issues(&PHP_ENDINGS, true).is_empty());
    }

    #[test]
    fn an_uploaded_include_page_is_proved_by_its_lookup() {
        use webprobe_collab::collaborator::{DnsInteraction, InteractionDetail};
        crate::test_checks();
        let seen: std::sync::Arc<std::sync::Mutex<Vec<String>>> = Default::default();
        let log = seen.clone();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        // Keeps the file under its name and says where.
        let port = super::super::tests::lab_serve(listener, move |_, _, raw| {
            log.lock().unwrap().push(raw.to_string());
            let name = (raw.split_once("filename=\""))
                .and_then(|(_, rest)| rest.split_once('"'))
                .map_or("", |(name, _)| name);
            let body = format!("{{\"location\":\"/files/{name}\"}}");
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        });
        let shared = audit(port);
        let sent = seen.lock().unwrap().join("\n");
        let page = "<!--#exec cmd=\"nslookup -q=cname tok0.oast.test\" -->";
        assert!(sent.contains(".shtml\"") && sent.contains(page), "{sent}");
        assert!(
            sent.lines()
                .any(|l| l.starts_with("GET /files/zq") && l.contains(".shtml ")),
            "{sent}"
        );
        // A plain lookup of the name proves nothing; the command's does.
        let mut call = super::super::named_vuln_tests::lookup("tok0");
        let plain = shared.oob.match_interactions(&[call.clone()]);
        assert!(plain.iter().all(|i| i.name != "SSI injection"));
        call.id = 2;
        call.detail = InteractionDetail::Dns(DnsInteraction {
            qname: "tok0.oast.test".into(),
            qtype: 5,
            raw_query: Vec::new(),
        });
        let found = shared.oob.match_interactions(&[call]);
        assert_eq!(found[0].name, "SSI injection");
    }
}
