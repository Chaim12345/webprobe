//! `scanner.modifying_parameter_locations`: Burp also audits a parameter
//! moved to another location (a URL parameter sent in the body or a
//! cookie, and so on), since an application may read a parameter from
//! wherever it arrives. Each move gives a new base request with that one
//! parameter moved; only the moved parameter is audited in it.

pub use crate::scan_config::{ParamMoves, Place};

/// One moved base request: the request, and the moved parameter's new
/// place and name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Moved {
    pub req: String,
    pub to: Place,
    pub name: String,
}

/// A request split into the parts a move touches.
struct Parts {
    method: String,
    path: String,
    query: Vec<(String, String)>,
    version: String,
    headers: Vec<(String, String)>,
    cookies: Vec<(String, String)>,
    /// The form body's parameters; None when the body is not a form.
    form: Option<Vec<(String, String)>>,
    /// A body that is not a form, kept as is.
    other_body: String,
}

fn pairs(s: &str, sep: &str) -> Vec<(String, String)> {
    s.split(sep)
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(|p| match p.split_once('=') {
            Some((k, v)) => (k.to_string(), v.to_string()),
            None => (p.to_string(), String::new()),
        })
        .collect()
}

fn join(p: &[(String, String)], sep: &str) -> String {
    p.iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(sep)
}

fn split(req: &str) -> Option<Parts> {
    let (head, body) = req.split_once("\r\n\r\n").unwrap_or((req, ""));
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let (method, target, version) = (
        first.next()?,
        first.next()?,
        first.next().unwrap_or("HTTP/1.1"),
    );
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut headers = Vec::new();
    let mut cookies = Vec::new();
    let mut form_ct = false;
    for l in lines {
        let (k, v) = l.split_once(':')?;
        let v = v.trim();
        if k.eq_ignore_ascii_case("cookie") {
            cookies.extend(pairs(v, ";"));
            continue;
        }
        if k.eq_ignore_ascii_case("content-length") {
            continue;
        }
        if k.eq_ignore_ascii_case("content-type") {
            form_ct = v
                .to_ascii_lowercase()
                .starts_with("application/x-www-form-urlencoded");
        }
        headers.push((k.to_string(), v.to_string()));
    }
    let (form, other_body) = if form_ct || body.is_empty() {
        (Some(pairs(body, "&")), String::new())
    } else {
        (None, body.to_string())
    };
    Some(Parts {
        method: method.to_string(),
        path: path.to_string(),
        query: pairs(query, "&"),
        version: version.to_string(),
        headers,
        cookies,
        form,
        other_body,
    })
}

fn render(p: &Parts) -> String {
    let mut method = p.method.clone();
    let mut headers = p.headers.clone();
    let body = match &p.form {
        Some(f) if !f.is_empty() => {
            // A form body needs a method that carries one, and its type.
            if method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD") {
                method = "POST".into();
            }
            if !headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            {
                headers.push((
                    "Content-Type".into(),
                    "application/x-www-form-urlencoded".into(),
                ));
            }
            join(f, "&")
        }
        Some(_) => String::new(),
        None => p.other_body.clone(),
    };
    let target = if p.query.is_empty() {
        p.path.clone()
    } else {
        format!("{}?{}", p.path, join(&p.query, "&"))
    };
    let mut out = format!("{method} {target} {}\r\n", p.version);
    for (k, v) in &headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    if !p.cookies.is_empty() {
        out.push_str(&format!("Cookie: {}\r\n", join(&p.cookies, "; ")));
    }
    if !body.is_empty() || !method.eq_ignore_ascii_case("GET") {
        out.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    out.push_str("\r\n");
    out.push_str(&body);
    out
}

fn list(p: &mut Parts, place: Place) -> Option<&mut Vec<(String, String)>> {
    match place {
        Place::Url => Some(&mut p.query),
        Place::Cookie => Some(&mut p.cookies),
        Place::Body => p.form.as_mut(),
    }
}

/// Every moved base request `moves` makes of `req`: one per parameter and
/// move. A parameter already present under its name in the target place is
/// not moved there.
pub fn moved_requests(req: &str, moves: ParamMoves) -> Vec<Moved> {
    let mut out = Vec::new();
    for (from, to) in moves.enabled() {
        let Some(mut probe) = split(req) else {
            return out;
        };
        let Some(source) = list(&mut probe, from).cloned() else {
            continue;
        };
        for (i, (name, value)) in source.iter().enumerate() {
            let Some(mut p) = split(req) else { continue };
            if list(&mut p, to).is_none_or(|t| t.iter().any(|(n, _)| n == name)) {
                continue;
            }
            if let Some(src) = list(&mut p, from) {
                src.remove(i);
            }
            if let Some(dst) = list(&mut p, to) {
                dst.push((name.clone(), value.clone()));
            }
            out.push(Moved {
                req: render(&p),
                to,
                name: name.clone(),
            });
        }
    }
    out
}

/// Audit each moved parameter: every move gives a base request of its own,
/// with its own baseline, and only the moved parameter is audited in it.
/// Collaborator payloads are not allocated for these requests. Returns
/// whether any item failed (scanner error handling).
pub fn run_moved_points(
    cx: &crate::scan::ScanCtx,
    config: &crate::scan_config::ScanConfig,
) -> bool {
    if !config.param_moves.any() {
        return false;
    }
    let mut failed = false;
    for moved in moved_requests(&cx.req, config.param_moves) {
        if cx
            .shared
            .scan
            .run()
            .stop
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            break;
        }
        let Some(point) = crate::scan::insertion::audit_points(&moved.req, config)
            .into_iter()
            .find(|p| moved.to.holds(&p.kind) && p.name == moved.name)
        else {
            continue;
        };
        let parts = webprobe_support::util::parse_http(moved.req.as_bytes());
        let mut entry = cx.entry.clone();
        entry.method = parts.method.clone();
        entry.req_raw = moved.req.as_str().into();
        let variant = crate::scan::ScanCtx::start(
            cx.shared.clone(),
            entry,
            moved.req,
            parts,
            cx.host.clone(),
            cx.port,
            cx.settings,
            Vec::new(),
            Vec::new(),
            cx.item,
            cx.host_scope.clone(),
            cx.collect_gen,
        );
        failed |= (crate::scan::active_checks_registered().run_point_checks)(&variant, &[point]);
    }
    failed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_parameter_moves_on_its_own() {
        let req = "GET /p?a=1&b=2 HTTP/1.1\r\nHost: h\r\nCookie: s=x\r\n\r\n";
        let all = ParamMoves {
            url_to_body: true,
            url_to_cookie: true,
            cookie_to_url: true,
            ..Default::default()
        };
        let got = moved_requests(req, all);
        let shown: Vec<(&str, Place, &str)> = got
            .iter()
            .map(|m| (m.req.as_str(), m.to, m.name.as_str()))
            .collect();
        assert_eq!(
            shown,
            [
                (
                    "POST /p?b=2 HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\nCookie: s=x\r\nContent-Length: 3\r\n\r\na=1",
                    Place::Body,
                    "a"
                ),
                (
                    "POST /p?a=1 HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\nCookie: s=x\r\nContent-Length: 3\r\n\r\nb=2",
                    Place::Body,
                    "b"
                ),
                (
                    "GET /p?b=2 HTTP/1.1\r\nHost: h\r\nCookie: s=x; a=1\r\n\r\n",
                    Place::Cookie,
                    "a"
                ),
                (
                    "GET /p?a=1 HTTP/1.1\r\nHost: h\r\nCookie: s=x; b=2\r\n\r\n",
                    Place::Cookie,
                    "b"
                ),
                (
                    "GET /p?a=1&b=2&s=x HTTP/1.1\r\nHost: h\r\n\r\n",
                    Place::Url,
                    "s"
                ),
            ]
        );
    }

    #[test]
    fn a_body_that_is_not_a_form_takes_and_gives_nothing() {
        let req = "POST /p?a=1 HTTP/1.1\r\nHost: h\r\nContent-Type: application/json\r\nContent-Length: 7\r\n\r\n{\"x\":1}";
        let moves = ParamMoves {
            url_to_body: true,
            body_to_url: true,
            ..Default::default()
        };
        assert!(moved_requests(req, moves).is_empty());
        let form = "POST /p HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 3\r\n\r\nq=1";
        let got = moved_requests(
            form,
            ParamMoves {
                body_to_url: true,
                ..Default::default()
            },
        );
        assert_eq!(got.len(), 1);
        assert!(
            got[0].req.starts_with("POST /p?q=1 HTTP/1.1\r\n"),
            "{}",
            got[0].req
        );
        assert_eq!(
            ParamMoves::default().from_tree(
                &ParamMoves {
                    cookie_to_body: true,
                    ..Default::default()
                }
                .to_tree()
            ),
            ParamMoves {
                cookie_to_body: true,
                ..Default::default()
            }
        );
    }
}
