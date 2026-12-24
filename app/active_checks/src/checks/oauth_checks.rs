//! OAuth authorization-endpoint checks (WebProbe extras: Burp has no such
//! issue types, so they run and report only with "WebProbe extra checks"
//! on).
//!
//! A request to an authorization endpoint (`response_type`, `client_id`
//! and `redirect_uri` in the query) is first sent hardened: with a `state`
//! and an S256 PKCE challenge. Only when that is granted (a redirect to
//! the registered `redirect_uri` carrying `code=` or `access_token=`) is
//! each weakened variant sent, and a weakened variant that is still
//! granted is reported:
//!
//! - `response_type=token`: OAuth implicit flow;
//! - no `state`: OAuth state parameter missing;
//! - `code_challenge_method=plain`, or no challenge: OAuth PKCE absent or
//!   downgraded;
//! - a `redirect_uri` on another host that starts with the registered
//!   one, or names it as userinfo: OAuth redirect_uri validation bypass.
//!
//! Each issue is reported once per endpoint.

use super::*;

pub const OAUTH_IMPLICIT_ISSUE: &str = "OAuth implicit flow";
pub const OAUTH_STATE_ISSUE: &str = "OAuth state parameter missing";
pub const OAUTH_PKCE_ISSUE: &str = "OAuth PKCE absent or downgraded";
pub const OAUTH_REDIRECT_ISSUE: &str = "OAuth redirect_uri validation bypass";

/// The request target's query pairs (raw, still encoded).
fn query_pairs(raw: &str) -> Option<Vec<(String, String)>> {
    let line = raw.split("\r\n").next()?;
    let target = line.split(' ').nth(1)?;
    let (_, q) = target.split_once('?')?;
    Some(
        q.split('&')
            .filter(|p| !p.is_empty())
            .map(|p| {
                let (k, v) = p.split_once('=').unwrap_or((p, ""));
                (k.to_string(), v.to_string())
            })
            .collect(),
    )
}

/// `raw` with its query replaced by `pairs`.
fn with_query(raw: &str, pairs: &[(String, String)]) -> Option<String> {
    let (line, rest) = raw.split_once("\r\n")?;
    let mut parts = line.splitn(3, ' ');
    let (method, target, version) = (parts.next()?, parts.next()?, parts.next()?);
    let path = target.split('?').next()?;
    let q: Vec<String> = pairs.iter().map(|(k, v)| format!("{k}={v}")).collect();
    Some(format!(
        "{method} {path}?{} {version}\r\n{rest}",
        q.join("&")
    ))
}

fn set(pairs: &mut Vec<(String, String)>, k: &str, v: Option<&str>) {
    pairs.retain(|(n, _)| n != k);
    if let Some(v) = v {
        pairs.push((k.to_string(), util::encode_url_param(v)));
    }
}

fn get(pairs: &[(String, String)], k: &str) -> Option<String> {
    pairs
        .iter()
        .find(|(n, _)| n == k)
        .map(|(_, v)| util::url_decode(v))
}

/// Host of an absolute URL, lowercased.
fn url_host(url: &str) -> Option<String> {
    let rest = url.split_once("://")?.1;
    let auth = rest.split(['/', '?', '#']).next()?;
    let auth = auth.rsplit('@').next()?;
    Some(auth.split(':').next()?.to_ascii_lowercase())
}

/// The response grants an authorization to `host`: a redirect there
/// carrying a code or a token.
fn granted_to(resp: &[u8], host: &str) -> Option<String> {
    let p = util::parse_http(resp);
    if !p.status.starts_with('3') {
        return None;
    }
    let loc = util::get_header(&p.headers, "Location")?;
    (url_host(&loc).as_deref() == Some(host)
        && (loc.contains("code=") || loc.contains("access_token=")))
    .then_some(loc)
}

/// OAuth authorization endpoint weaknesses.
pub struct OAuthAuthorization;

impl RequestCheck for OAuthAuthorization {
    fn id(&self) -> &'static str {
        "active.oauth-authorization"
    }
    fn issue(&self) -> &'static str {
        OAUTH_STATE_ISSUE
    }
    fn scope(&self) -> Scope {
        Scope::Request
    }
    fn run(&self, cx: &ScanCtx) {
        if cx.stopped() || !cx.runs(self.issue()) {
            return;
        }
        let Some(pairs) = query_pairs(&cx.req) else {
            return;
        };
        let (Some(_), Some(_), Some(redirect)) = (
            get(&pairs, "response_type"),
            get(&pairs, "client_id"),
            get(&pairs, "redirect_uri"),
        ) else {
            return;
        };
        let Some(host) = url_host(&redirect) else {
            return;
        };
        let tag = util::rnd_id(8).to_ascii_lowercase();
        let mut hard = pairs.clone();
        set(&mut hard, "response_type", Some("code"));
        set(&mut hard, "state", Some(&format!("wp{tag}")));
        set(
            &mut hard,
            "code_challenge",
            Some("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"),
        );
        set(&mut hard, "code_challenge_method", Some("S256"));
        let send = |p: &[(String, String)]| -> Option<(String, Vec<u8>)> {
            let req = with_query(&cx.req, p)?;
            let resp = cx.send(req.as_bytes())?;
            Some((req, resp))
        };
        let Some((_, hresp)) = send(&hard) else {
            return;
        };
        if granted_to(&hresp, &host).is_none() {
            return;
        }
        let path = cx.entry.path.split('?').next().unwrap_or("/").to_string();
        let once = |issue: &str| {
            cx.state()
                .openapi_hosts
                .lock()
                .insert(format!("oauth|{issue}|{}:{}{path}", cx.host, cx.port))
        };
        let mut issues = Vec::new();
        let mut add = |issue: &'static str,
                       sev: &str,
                       what: String,
                       req: &str,
                       resp: &[u8],
                       loc: &str| {
            if !once(issue) {
                return;
            }
            let mut i = mk(
                sev,
                issue,
                &cx.entry,
                format!(
                    "The authorization endpoint grants a request with a state and an S256 PKCE challenge. {what} was granted too: the server redirected to <b>{}</b>.",
                    util::html_encode(loc)
                ),
            );
            i.confidence = "Firm".into();
            issues.push(i.with_evidence(vec![ScanEvidence::new(req.as_bytes(), Some(resp))]));
        };
        let mut implicit = hard.clone();
        set(&mut implicit, "response_type", Some("token"));
        if let Some((req, resp)) = send(&implicit)
            && let Some(loc) = granted_to(&resp, &host).filter(|l| l.contains("access_token="))
        {
            add(OAUTH_IMPLICIT_ISSUE, "low", "The same request with <b>response_type=token</b> (implicit flow, which hands the access token to the browser in the URL)".into(), &req, &resp, &loc);
        }
        let mut stateless = hard.clone();
        set(&mut stateless, "state", None);
        if let Some((req, resp)) = send(&stateless)
            && let Some(loc) = granted_to(&resp, &host)
        {
            add(OAUTH_STATE_ISSUE, "medium", "The same request without a <b>state</b> parameter (so the client cannot tie the answer to the login it started: login CSRF)".into(), &req, &resp, &loc);
        }
        let mut plain = hard.clone();
        set(&mut plain, "code_challenge_method", Some("plain"));
        let mut nopkce = hard.clone();
        set(&mut nopkce, "code_challenge", None);
        set(&mut nopkce, "code_challenge_method", None);
        for (p, what) in [
            (
                plain,
                "The same request with <b>code_challenge_method=plain</b> (a challenge equal to the verifier, which protects nothing once intercepted)",
            ),
            (nopkce, "The same request with no PKCE challenge"),
        ] {
            if let Some((req, resp)) = send(&p)
                && let Some(loc) = granted_to(&resp, &host)
            {
                add(OAUTH_PKCE_ISSUE, "low", what.into(), &req, &resp, &loc);
                break;
            }
        }
        let evil = format!("wp{tag}.test");
        let scheme_end = redirect.find("://").map(|i| i + 3).unwrap_or(0);
        let after_host = &redirect[scheme_end..];
        let host_end = after_host.find(['/', '?', '#']).unwrap_or(after_host.len());
        let (orig_auth, tail) = after_host.split_at(host_end);
        for bad in [
            format!("{}{orig_auth}.{evil}{tail}", &redirect[..scheme_end]),
            format!("{}{orig_auth}@{evil}{tail}", &redirect[..scheme_end]),
        ] {
            let mut p = hard.clone();
            set(&mut p, "redirect_uri", Some(&bad));
            let Some(bad_host) = url_host(&bad) else {
                continue;
            };
            if let Some((req, resp)) = send(&p)
                && let Some(loc) = granted_to(&resp, &bad_host)
            {
                add(
                    OAUTH_REDIRECT_ISSUE,
                    "high",
                    format!(
                        "The same request with <b>redirect_uri={}</b>, a URL on another host,",
                        util::html_encode(&bad)
                    ),
                    &req,
                    &resp,
                    &loc,
                );
                break;
            }
        }
        if !issues.is_empty() {
            cx.report(issues);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grants_and_hosts_are_read() {
        let r = |loc: &str| format!("HTTP/1.1 302 Found\r\nLocation: {loc}\r\n\r\n").into_bytes();
        assert!(granted_to(&r("https://client.example/cb?code=x"), "client.example").is_some());
        assert!(
            granted_to(
                &r("https://client.example/cb?error=denied"),
                "client.example"
            )
            .is_none()
        );
        assert!(
            granted_to(
                &r("https://client.example.wp1.test/cb?code=x"),
                "client.example"
            )
            .is_none()
        );
        assert_eq!(
            url_host("https://client.example@wp1.test/cb").as_deref(),
            Some("wp1.test")
        );
        let req = "GET /oauth/authorize?response_type=code&client_id=demo&redirect_uri=https%3A%2F%2Fclient.example%2Fcb HTTP/1.1\r\nHost: t\r\n\r\n";
        let mut p = query_pairs(req).expect("pairs");
        assert_eq!(
            get(&p, "redirect_uri").as_deref(),
            Some("https://client.example/cb")
        );
        set(&mut p, "state", Some("s1"));
        set(&mut p, "client_id", None);
        let out = with_query(req, &p).expect("query");
        assert!(out.starts_with("GET /oauth/authorize?response_type=code&redirect_uri=https%3A%2F%2Fclient.example%2Fcb&state=s1 HTTP/1.1\r\n"));
    }
}
