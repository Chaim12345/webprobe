//! JavaScript recon, in the manner of LinkFinder, jsluice and gitleaks:
//! endpoints (paths, URLs, `fetch`/`axios`/XHR targets) and secrets (cloud
//! keys, tokens, private keys) pulled out of scripts and pages. Secrets are
//! shown masked.
//!
//! Works over captured traffic (no requests) in the desktop's "Find
//! endpoints and secrets" site-map action and the `js_recon` agent tool,
//! and over fetched pages and their scripts in `webprobe-headless jsrecon`.

use std::collections::BTreeMap;

/// An endpoint a script or page names.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Endpoint {
    pub value: String,
    /// Where it was seen (first few URLs).
    pub sources: Vec<String>,
}

/// A secret, masked.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Secret {
    pub kind: String,
    /// The first and last few characters, the rest masked.
    pub masked: String,
    pub source: String,
}

#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct Recon {
    pub endpoints: Vec<Endpoint>,
    pub secrets: Vec<Secret>,
}

/// (kind, pattern); the whole match, or its first group, is the secret.
pub(crate) const SECRET_RULES: &[(&str, &str)] = &[
    ("AWS access key id", r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"),
    ("Google API key", r"\b(AIza[0-9A-Za-z_\-]{35})\b"),
    (
        "GitHub token",
        r"\b((?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{36})\b",
    ),
    (
        "GitHub fine-grained token",
        r"\b(github_pat_[0-9A-Za-z_]{82})\b",
    ),
    ("GitLab token", r"\b(glpat-[0-9A-Za-z_\-]{20})\b"),
    (
        "AWS secret access key",
        r"(?i)aws.{0,20}?secret.{0,20}?['\x22]([0-9A-Za-z/+]{40})['\x22]",
    ),
    (
        "Azure storage account key",
        r"AccountKey=([A-Za-z0-9+/]{86}==)",
    ),
    ("Slack token", r"\b(xox[abprs]-[0-9A-Za-z\-]{10,72})\b"),
    (
        "Slack webhook",
        r"(https://hooks\.slack\.com/services/T[0-9A-Z]+/B[0-9A-Z]+/[0-9A-Za-z]+)",
    ),
    (
        "Stripe secret key",
        r"\b((?:sk|rk)_live_[0-9A-Za-z]{24,99})\b",
    ),
    ("Twilio API key", r"\b(SK[0-9a-f]{32})\b"),
    (
        "SendGrid API key",
        r"\b(SG\.[0-9A-Za-z_\-]{22}\.[0-9A-Za-z_\-]{43})\b",
    ),
    ("Mailgun API key", r"\b(key-[0-9a-f]{32})\b"),
    ("npm token", r"\b(npm_[0-9A-Za-z]{36})\b"),
    ("OpenAI API key", r"\b(sk-(?:proj-)?[0-9A-Za-z_\-]{32,})\b"),
    ("Anthropic API key", r"\b(sk-ant-[0-9A-Za-z_\-]{32,})\b"),
    (
        "Private key",
        r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----)",
    ),
    (
        "JSON Web Token",
        r"\b(eyJ[0-9A-Za-z_\-]{10,}\.eyJ[0-9A-Za-z_\-]{10,}\.[0-9A-Za-z_\-]{10,})\b",
    ),
    (
        "Basic auth in URL",
        r"(?i)\b(https?://[^\s:/@'\x22]{1,64}:[^\s:/@'\x22]{1,64}@[a-z0-9.\-]+)",
    ),
    (
        "Hard-coded credential",
        r#"(?i)\b(?:api[_-]?key|apikey|secret|client[_-]?secret|access[_-]?token|auth[_-]?token|password|passwd)\b['"]?\s*[:=]\s*['"]([^'"\s]{12,128})['"]"#,
    ),
];

fn secret_res() -> &'static [(&'static str, regex::Regex)] {
    static RE: std::sync::LazyLock<Vec<(&'static str, regex::Regex)>> =
        std::sync::LazyLock::new(|| {
            SECRET_RULES
                .iter()
                .filter_map(|(k, p)| regex::Regex::new(p).ok().map(|r| (*k, r)))
                .collect()
        });
    &RE
}

/// LinkFinder's shape of an endpoint inside quotes: a full URL, a path
/// starting with `/`, `./` or `../`, or a relative path with a file
/// extension or a `?`.
fn endpoint_re() -> &'static regex::Regex {
    static RE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(
            r#"["'`]((?:[a-zA-Z][a-zA-Z0-9+.\-]*://[^"'`\s<>]{3,})|(?:(?:\.{1,2})?/[a-zA-Z0-9_\-.~%$@:]+(?:/[a-zA-Z0-9_\-.~%$@:{}]*)*(?:\?[^"'`\s<>]*)?)|(?:[a-zA-Z0-9_\-/]{1,}/[a-zA-Z0-9_\-/.]{1,}\.(?:php|asp|aspx|jsp|json|action|html|js|txt|xml)(?:\?[^"'`\s<>]*)?))["'`]"#,
        )
        .expect("endpoint pattern")
    });
    &RE
}

/// How much of each end of a secret of `len` is shown: up to four, and
/// never more than two fifths of it in all.
pub fn shown_ends(len: usize) -> usize {
    if len > 10 { (len / 5).min(4) } else { 0 }
}

pub fn mask(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let ends = shown_ends(chars.len());
    let head: String = chars[..ends].iter().collect();
    let tail: String = chars[chars.len() - ends..].iter().collect();
    format!(
        "{head}{}{tail}",
        "*".repeat((chars.len() - 2 * ends).min(24))
    )
}

/// One secret a rule matched in a text, unmasked.
pub struct SecretHit<'a> {
    pub kind: &'static str,
    pub value: &'a str,
    /// Where `value` begins in the text.
    pub start: usize,
}

/// Every match of [`SECRET_RULES`] in `text` that is not an obvious
/// placeholder, in rule order. No rule is started once `budget` is used up.
/// Preparing the rules, which the first call does, does not count.
pub fn secret_hits(text: &str, budget: Option<std::time::Duration>) -> Vec<SecretHit<'_>> {
    let rules = secret_res();
    let began = std::time::Instant::now();
    let late = || budget.is_some_and(|b| began.elapsed() >= b);
    let mut out = Vec::new();
    for &(kind, ref re) in rules {
        if late() {
            break;
        }
        for c in re.captures_iter(text) {
            if late() {
                break;
            }
            let Some(m) = c.get(1).or_else(|| c.get(0)) else {
                continue;
            };
            // Anthropic's keys begin like OpenAI's and have their own rule.
            if kind == "OpenAI API key" && m.as_str().starts_with("sk-ant-") {
                continue;
            }
            // The quote that ends a label, as in `"Password:"),show("`, is
            // followed by code and not by a value.
            if kind == "Hard-coded credential"
                && m.as_str().starts_with([')', ']', '}', ',', ';', '+', '?'])
            {
                continue;
            }
            // Placeholders are not secrets.
            let low = m.as_str().to_ascii_lowercase();
            if [
                "xxxx",
                "your_",
                "example",
                "changeme",
                "placeholder",
                "<",
                "${",
            ]
            .iter()
            .any(|p| low.contains(p))
            {
                continue;
            }
            out.push(SecretHit {
                kind,
                value: m.as_str(),
                start: m.start(),
            });
        }
    }
    out
}

/// Strings that look like endpoints but are not worth listing.
fn noise(v: &str) -> bool {
    let low = v.to_ascii_lowercase();
    v.len() < 2
        || v == "//"
        || low.starts_with("data:")
        || low.starts_with("javascript:")
        || low.starts_with("mailto:")
        || low.starts_with("http://www.w3.org/")
        || low.starts_with("https://www.w3.org/")
        || low.contains("schemas.xmlsoap.org")
        || [".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".eot", ".css"]
            .iter()
            .any(|e| low.split('?').next().unwrap_or("").ends_with(e))
        || v.chars().all(|c| c == '/' || c == '.')
        // Date formats and MIME types look like paths.
        || low.starts_with("text/")
        || low.starts_with("application/")
        || low.starts_with("image/")
        || low.split('/').all(|p| p.len() <= 2)
}

/// The body of a raw response, if it is a script, HTML or JSON.
fn readable_body(resp: &[u8]) -> Option<String> {
    let head_end = webprobe_support::util::find_head_end(resp).unwrap_or(resp.len());
    let head = String::from_utf8_lossy(&resp[..head_end]).to_ascii_lowercase();
    let ct = head
        .lines()
        .find_map(|l| l.strip_prefix("content-type:"))
        .unwrap_or("")
        .trim()
        .to_string();
    let textual = ct.is_empty()
        || ct.contains("javascript")
        || ct.contains("ecmascript")
        || ct.contains("html")
        || ct.contains("json")
        || ct.contains("text/plain");
    if !textual {
        return None;
    }
    let end = resp.len().min(head_end + 4 * 1024 * 1024);
    Some(String::from_utf8_lossy(&resp[head_end..end]).into_owned())
}

/// Endpoint strings quoted in `text` (a script, or HTML with inline
/// scripts), as written, without the noise [`Collector`] also drops.
pub fn endpoints_in(text: &str) -> Vec<String> {
    let mut out: Vec<String> = endpoint_re()
        .captures_iter(text)
        .filter_map(|c| c.get(1).map(|m| m.as_str().to_string()))
        .filter(|v| !noise(v))
        .collect();
    out.extend(built_urls(text).into_iter().filter(|v| !noise(v)));
    out.sort();
    out.dedup();
    out
}

/// What stands for a value a script fills in: the id of a first record.
const FILLED_IN: &str = "1";

/// How far a name of one or two letters keeps the value it was given: a
/// minifier uses the same few for everything.
const SHORT_NAME_FOR: usize = 2_000;

/// The longest address that is put together. A script can add to a name again
/// and again (`a = a + "/x"`), and each turn keeps all of the turns before it.
const BUILT_LENGTH: usize = 2_000;

/// The most bytes that one script's bases and addresses may take together.
const BUILT_BYTES: usize = 1 << 20;

/// The addresses `text` puts together from a base and the rest, or with a
/// value in the middle, with [`FILLED_IN`] for each value:
/// `` `${API}/users/${id}` ``, `this.host + "/search?q=" + term`. The base is
/// what its name was last given before that: `const API = "/api/v1"`. A base
/// that is not known is taken for the site's own address.
fn built_urls(text: &str) -> Vec<String> {
    use std::sync::LazyLock;
    static BASE: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(
            r#"([A-Za-z_$][\w$]*)\s*[=:]\s*(?:([A-Za-z_$][\w$.]*)\s*\+\s*)?["'`](?:\$\{([\w$.]+)\})?(/[\w\-./~%]*|https?://[^"'`\s<>{}$]+)["'`]"#,
        )
        .expect("base pattern")
    });
    static TEMPLATE: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(
            r"`(?:\$\{([^{}`]{1,80})\})?(/(?:[\w\-./~%?=&@:,+]|\$\{[^{}`]{1,80}\})*)`",
        )
        .expect("template pattern")
    });
    static JOINED: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r#"([A-Za-z_$][\w$.]*)\s*\+\s*["'`](/[\w\-./~%?=&@:,]*)["'`](\s*\+)?"#)
            .expect("joined pattern")
    });
    static VALUE: LazyLock<regex::Regex> =
        LazyLock::new(|| regex::Regex::new(r"\$\{[^{}`]*\}").expect("value pattern"));

    fn last_name(expression: &str) -> &str {
        expression.rsplit('.').next().unwrap_or(expression)
    }
    type Bases<'a> = BTreeMap<&'a str, Vec<(usize, Option<String>)>>;
    let mut bases = Bases::new();
    let known = |bases: &Bases, expression: &str, at: usize| {
        let name = last_name(expression);
        let given = bases.get(name)?;
        let (since, base) = &given[given.partition_point(|(p, _)| *p < at).checked_sub(1)?];
        let kept = name.len() > 2 || at - since < SHORT_NAME_FOR;
        kept.then(|| base.clone())
    };
    let room = std::cell::Cell::new(BUILT_BYTES);
    let join = |base: &str, rest: &str| {
        let base = base.trim_end_matches('/');
        let length = base.len() + rest.len();
        let left = room.get().checked_sub(length)?;
        (length <= BUILT_LENGTH).then(|| {
            room.set(left);
            format!("{base}{rest}")
        })
    };
    for c in BASE.captures_iter(text) {
        let (Some(name), Some(value)) = (c.get(1), c.get(4)) else {
            continue;
        };
        let on = c.get(2).or_else(|| c.get(3));
        let base = on.and_then(|on| known(&bases, on.as_str(), on.start()));
        // A name whose value got too long stays without one: from there on it
        // is neither what it was before nor the site's own address.
        let value = base
            .unwrap_or_else(|| Some(String::new()))
            .and_then(|base| join(&base, value.as_str()));
        bases
            .entry(name.as_str())
            .or_default()
            .push((name.start(), value));
    }
    let mut out = Vec::new();
    for c in TEMPLATE.captures_iter(text) {
        let (Some(whole), Some(rest)) = (c.get(0), c.get(2)) else {
            continue;
        };
        let base = (c.get(1)).and_then(|on| known(&bases, on.as_str(), whole.start()));
        if base.is_none() && c.get(1).is_none() && !rest.as_str().contains("${") {
            continue;
        }
        let rest = VALUE.replace_all(rest.as_str(), FILLED_IN);
        let base = base.unwrap_or_else(|| Some(String::new()));
        out.extend(base.and_then(|base| join(&base, &rest)));
    }
    for c in JOINED.captures_iter(text) {
        let (Some(on), Some(rest)) = (c.get(1), c.get(2)) else {
            continue;
        };
        let Some(base) = known(&bases, on.as_str(), on.start()).flatten() else {
            continue;
        };
        let Some(mut url) = join(&base, rest.as_str()) else {
            continue;
        };
        if c.get(3).is_some() && url.ends_with(['/', '=']) {
            url.push_str(FILLED_IN);
        }
        out.push(url);
    }
    out
}

/// Collects over many responses.
#[derive(Default)]
pub struct Collector {
    endpoints: BTreeMap<String, Vec<String>>,
    secrets: BTreeMap<(String, String), Secret>,
}

impl Collector {
    pub fn add(&mut self, resp: &[u8], url: &str) {
        let Some(body) = readable_body(resp) else {
            return;
        };
        for c in endpoint_re().captures_iter(&body) {
            let Some(v) = c.get(1).map(|m| m.as_str()) else {
                continue;
            };
            if noise(v) {
                continue;
            }
            let src = self.endpoints.entry(v.to_string()).or_default();
            if src.len() < 3 && !src.iter().any(|s| s == url) {
                src.push(url.to_string());
            }
        }
        for SecretHit { kind, value, .. } in secret_hits(&body, None) {
            let masked = if kind == "Private key" {
                value.to_string()
            } else {
                mask(value)
            };
            self.secrets
                .entry((kind.to_string(), value.to_string()))
                .or_insert_with(|| Secret {
                    kind: kind.to_string(),
                    masked,
                    source: url.to_string(),
                });
        }
    }

    pub fn finish(self) -> Recon {
        Recon {
            endpoints: self
                .endpoints
                .into_iter()
                .map(|(value, sources)| Endpoint { value, sources })
                .collect(),
            secrets: self.secrets.into_values().collect(),
        }
    }
}

/// Script URLs a page loads, made absolute against `page_url`.
pub fn script_urls(resp: &[u8], page_url: &str) -> Vec<String> {
    let Some(body) = readable_body(resp) else {
        return Vec::new();
    };
    static RE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r#"(?i)<script[^>]*\ssrc\s*=\s*["']?([^"'\s>]+)"#).expect("script src")
    });
    let (origin, dir) = match page_url.split_once("://") {
        Some((scheme, rest)) => {
            let auth = rest.split('/').next().unwrap_or(rest);
            let path = &rest[auth.len()..];
            let dir = &path[..path.rfind('/').map(|i| i + 1).unwrap_or(0)];
            (
                format!("{scheme}://{auth}"),
                if dir.is_empty() {
                    "/".to_string()
                } else {
                    dir.to_string()
                },
            )
        }
        None => return Vec::new(),
    };
    let scheme = page_url.split("://").next().unwrap_or("https");
    RE.captures_iter(&body)
        .filter_map(|c| c.get(1).map(|m| m.as_str().to_string()))
        .map(|s| {
            if s.contains("://") {
                s
            } else if let Some(rest) = s.strip_prefix("//") {
                format!("{scheme}://{rest}")
            } else if s.starts_with('/') {
                format!("{origin}{s}")
            } else {
                format!("{origin}{dir}{s}")
            }
        })
        .collect()
}

/// Recon over the captured responses of `origin`, without sending.
pub fn from_history(
    entries: &[impl std::borrow::Borrow<crate::net::HistEntry>],
    origin: &str,
    stop: &std::sync::atomic::AtomicBool,
) -> Recon {
    let mut c = Collector::default();
    for e in entries
        .iter()
        .map(|e| e.borrow())
        .take_while(|_| !stop.load(std::sync::atomic::Ordering::Relaxed))
        .filter(|e| crate::net::history_host_is(e, origin))
    {
        if let Some(r) = e.resp_raw.as_ref() {
            c.add(r, &format!("{origin}{}", e.path));
        }
    }
    c.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn js(body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    /// Each turn of this used to keep all of the turns before it.
    #[test]
    fn a_script_that_adds_to_a_name_again_and_again_costs_no_more_than_its_size() {
        let script = "path = path + \"/abcdefgh\";".repeat(4_000);
        let built = built_urls(&script);
        assert!(built.iter().all(|url| url.len() <= 2_000));
        let bytes: usize = built.iter().map(String::len).sum();
        assert!(bytes < 1_000_000, "{bytes}");
        // What comes after it is still read.
        let more = format!("{script}const api = \"/api\"; get(api + \"/users\");");
        assert!(built_urls(&more).contains(&"/api/users".to_string()));
    }

    #[test]
    fn addresses_a_script_puts_together_are_found() {
        let got = endpoints_in(
            r#"class Track{http=x(H);hostServer=E.hostServer;host=this.hostServer+`/rest/track-order`;
            find(t){return t=encodeURIComponent(t),this.http.get(`${this.host}/${t}`)}}
            class Reviews{host=this.hostServer+`/rest/products`;
            get(t){return this.http.get(`${this.host}/${t}/reviews`)}
            like(t){return this.http.post(this.host+`/reviews`,{id:t})}
            search(t){return this.http.get(`${this.hostServer}/rest/products/search?q=${t}`)}}
            const API = "/api/v1", USERS = API + "/users";
            fetch(`${USERS}/${user.id}/orders?page=${page}&size=20`);
            axios.get(API + "/items/" + id); fetch(`/teams/${team}`);
            const text = `${count} of ${total}`, half = `${a}/${b}`;"#,
        );
        for want in [
            "/rest/track-order/1",
            "/rest/products/1/reviews",
            "/rest/products/reviews",
            "/rest/products/search?q=1",
            "/api/v1/users/1/orders?page=1&size=20",
            "/api/v1/items/1",
            "/teams/1",
        ] {
            assert!(got.iter().any(|g| g == want), "{want} not in {got:?}");
        }
        assert!(
            !got.iter().any(|g| g.contains("of") || g == "/1"),
            "{got:?}"
        );
    }

    /// A minifier gives the same letter to one thing after another.
    #[test]
    fn a_short_name_keeps_its_value_only_nearby() {
        let near = r#"let e="/api";f(`${e}/users/${i}`);"#;
        assert!(endpoints_in(near).contains(&"/api/users/1".to_string()));
        let far = format!(
            r#"let e="/api";{}f(`${{e}}/users/${{i}}`);"#,
            " ".repeat(3_000)
        );
        assert!(!endpoints_in(&far).contains(&"/api/users/1".to_string()));
    }

    #[test]
    fn endpoints_and_secrets_from_a_script() {
        let body = r#"
            const API = "/api/v2/users";
            fetch('/api/v2/orders?id=' + id);
            axios.post(`https://api.example.test/graphql`, q);
            var tpl = "partials/header.html";
            var logo = "/static/logo.png";
            var fmt = "MM/DD";
            var mime = "application/json";
            const key = "AKIAIOSFODNN7EXAMPL1";
            const cfg = { apiKey: "AIzaSyD-1234567890abcdefghijklmnopqrstu" };
            const placeholder = "AKIAXXXXXXXXXXXXXXXX";
            var password = "s3cr3t-Passw0rd!x";
        "#;
        let mut c = Collector::default();
        c.add(&js(body), "https://h/app.js");
        let r = c.finish();
        let eps: Vec<&str> = r.endpoints.iter().map(|e| e.value.as_str()).collect();
        for e in [
            "/api/v2/users",
            "/api/v2/orders?id=",
            "https://api.example.test/graphql",
            "partials/header.html",
        ] {
            assert!(eps.contains(&e), "{e} in {eps:?}");
        }
        for e in ["/static/logo.png", "MM/DD", "application/json"] {
            assert!(!eps.contains(&e), "{e} kept: {eps:?}");
        }
        let kinds: Vec<&str> = r.secrets.iter().map(|s| s.kind.as_str()).collect();
        assert!(kinds.contains(&"AWS access key id"), "{kinds:?}");
        assert!(kinds.contains(&"Google API key"), "{kinds:?}");
        assert!(kinds.contains(&"Hard-coded credential"), "{kinds:?}");
        assert_eq!(
            r.secrets
                .iter()
                .filter(|s| s.kind == "AWS access key id")
                .count(),
            1
        );
        let aws = r
            .secrets
            .iter()
            .find(|s| s.kind == "AWS access key id")
            .unwrap();
        assert!(
            aws.masked.starts_with("AKIA")
                && aws.masked.contains('*')
                && !aws.masked.contains("SFODNN")
        );
    }

    #[test]
    fn the_code_behind_a_label_is_no_secret() {
        let found = |text: &str| secret_hits(text, None).len();
        assert_eq!(found(r#"e("label",{},"Password:"),o?e("code",null)"#), 0);
        assert_eq!(found(r#"u="a?password="+encodeURIComponent(p)+"&b=""#), 0);
        // Put together here, so no file holds something like a password.
        let value = ["Tr0ub4dor", "3xyz"].join("&");
        assert_eq!(found(&format!(r#"c={{password:"{value}"}}"#)), 1);
    }

    /// #1862: both providers' keys begin with `sk-`. The keys are put
    /// together here, so no file holds one.
    #[test]
    fn an_anthropic_key_is_not_also_an_openai_key() {
        let kinds = |key: String| -> Vec<String> {
            let mut c = Collector::default();
            c.add(&js(&format!("use('{key}')")), "https://h/app.js");
            c.finish().secrets.into_iter().map(|s| s.kind).collect()
        };
        let tail = "a1B2".repeat(12);
        assert_eq!(
            kinds(["sk", "ant", "api03", &tail].join("-")),
            ["Anthropic API key"]
        );
        assert_eq!(kinds(["sk", "proj", &tail].join("-")), ["OpenAI API key"]);
        assert_eq!(kinds(["sk", &tail].join("-")), ["OpenAI API key"]);
    }

    /// #1862: a short secret keeps most of its characters hidden.
    #[test]
    fn a_masked_secret_hides_more_than_it_shows() {
        for len in 1..=64 {
            let secret: String = ('a'..='z').cycle().take(len).collect();
            let hidden = mask(&secret).matches('*').count();
            assert!(hidden * 2 > len.min(40), "{len}: {}", mask(&secret));
        }
        let twelve: String = ('a'..='l').collect();
        assert_eq!(mask(&twelve), "ab********kl");
        let twenty: String = ('a'..='t').collect();
        assert_eq!(mask(&twenty), "abcd************qrst");
    }

    #[test]
    fn script_urls_are_made_absolute() {
        let page = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<script src=\"/a.js\"></script><script src='b.js'></script><script src=//cdn.x/c.js></script>";
        assert_eq!(
            script_urls(page, "https://h:8443/app/index.html"),
            vec![
                "https://h:8443/a.js",
                "https://h:8443/app/b.js",
                "https://cdn.x/c.js"
            ]
        );
    }

    #[test]
    fn images_are_not_read() {
        let mut c = Collector::default();
        c.add(
            b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n\r\n\"/api/x\" AKIAIOSFODNN7EXAMPL1",
            "u",
        );
        let r = c.finish();
        assert!(r.endpoints.is_empty() && r.secrets.is_empty());
    }
}
