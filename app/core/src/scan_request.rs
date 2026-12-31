//! What `POST /v0.1/scan` asks for (#2461): the start URLs, and the scope,
//! configurations, login and resource pool the scan runs with. The names are
//! those of Burp's REST API, so a script written for it works here.
//!
//! What a scan cannot do is refused with the reason, never left out: a caller
//! that sends a scope relies on it.

use std::sync::Arc;

use serde::Deserialize;
use serde_json::Value;

use crate::net::{self, AdvancedScopeRule, ScopeRules};
use crate::scan_library::{self, LibraryConfig};
use crate::tasks::{TaskKind, TaskScanSettings};

const MAX_URLS: usize = 1024;
const MAX_URL_LENGTH: usize = 8192;

/// Why a scan was not started. The text is for the caller.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("{0}")]
    Bad(String),
    #[error("scan accepts at most {MAX_URLS} URLs, each no longer than {MAX_URL_LENGTH} bytes")]
    TooLarge,
}

fn bad<T>(why: impl Into<String>) -> Result<T, Refusal> {
    Err(Refusal::Bad(why.into()))
}

/// A scan as it was asked for, ready for the task queue. It has no `Debug`:
/// the settings can hold a password.
pub struct ScanRequest {
    pub name: String,
    pub kind: TaskKind,
    pub settings: TaskScanSettings,
    /// The names of the configurations it runs with, in order.
    pub configurations: Vec<String>,
    /// What those set that WebProbe does not apply, a line each.
    pub not_applied: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    #[serde(default)]
    urls: Vec<String>,
    name: Option<String>,
    scope: Option<Value>,
    scan_configurations: Option<Vec<Configuration>>,
    application_logins: Option<Vec<Value>>,
    resource_pool: Option<String>,
    protocol_option: Option<ProtocolOption>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SimpleScope {
    #[serde(rename = "type")]
    _type: Option<String>,
    #[serde(default)]
    include: Vec<Prefix>,
    #[serde(default)]
    exclude: Vec<Prefix>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Prefix {
    rule: String,
}

#[derive(Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
enum Configuration {
    NamedConfiguration { name: String },
    CustomConfiguration { config: String },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UserLogin {
    #[serde(rename = "type")]
    _type: Option<String>,
    username: String,
    password: String,
    #[serde(rename = "label")]
    _label: Option<String>,
}

#[derive(Deserialize)]
enum ProtocolOption {
    #[serde(rename = "httpAndHttps")]
    HttpAndHttps,
    #[serde(rename = "specified")]
    Specified,
}

/// Read the body of a scan request. Nothing is sent or queued here.
pub fn read(shared: &Arc<net::Shared>, body: &[u8]) -> Result<ScanRequest, Refusal> {
    let body: Body =
        serde_json::from_slice(body).or_else(|e| bad(format!("the scan request: {e}")))?;
    if body.urls.is_empty() {
        return bad("a non-empty `urls` array is required");
    }
    if body.urls.len() > MAX_URLS || body.urls.iter().any(|url| url.len() > MAX_URL_LENGTH) {
        return Err(Refusal::TooLarge);
    }
    if let Some(url) = body.urls.iter().find(|url| web_url(url).is_none()) {
        return bad(format!("{url:?} is not an http or https URL"));
    }
    let both = matches!(body.protocol_option, Some(ProtocolOption::HttpAndHttps));
    let urls = body.urls.iter().map(|url| url.trim().to_string()).collect();
    let urls = with_protocols(urls, both);

    let mut settings = TaskScanSettings::current(shared);
    let chosen = configurations(body.scan_configurations.unwrap_or_default())?;
    let chosen: Vec<&LibraryConfig> = chosen.iter().collect();
    if !chosen.is_empty() {
        let applied =
            scan_library::apply(&chosen, &settings.config, settings.speed, settings.accuracy);
        settings.config = applied.config;
        settings.speed = applied.speed;
        settings.accuracy = applied.accuracy;
    }
    if let Some(scope) = body.scope {
        let (within, exclude) = scope_prefixes(scope)?;
        if let Some(url) = urls.iter().find(|url| !in_scope(&within, &exclude, url)) {
            return bad(format!("the start URL {url} is not in the scope"));
        }
        settings.config.crawl.within = within;
        settings.config.crawl.exclude = exclude;
    }
    settings.config.crawl.login = login(body.application_logins.unwrap_or_default())?;
    if let Some(pool) = body.resource_pool.filter(|name| !name.is_empty()) {
        if crate::resource_pool::find_pool(shared, &pool).is_none() {
            return bad(format!("unknown resource pool {pool:?}"));
        }
        settings.pool = Some(pool);
    }
    let name = (body.name.filter(|name| !name.trim().is_empty()))
        .unwrap_or_else(|| format!("REST API scan of {}", urls[0]));
    Ok(ScanRequest {
        name,
        kind: TaskKind::CrawlAudit {
            urls,
            audit_only: false,
        },
        settings,
        configurations: chosen.iter().map(|c| c.name.clone()).collect(),
        not_applied: scan_library::not_applied(&chosen),
    })
}

/// `text` as an http or https URL with a host.
fn web_url(text: &str) -> Option<url::Url> {
    let url = url::Url::parse(text.trim()).ok()?;
    (matches!(url.scheme(), "http" | "https") && url.has_host()).then_some(url)
}

/// The configurations by name, the user's own before the built-in ones, or as
/// they were exported.
fn configurations(asked: Vec<Configuration>) -> Result<Vec<LibraryConfig>, Refusal> {
    let mut saved = None;
    let mut out = Vec::new();
    for (i, one) in asked.into_iter().enumerate() {
        out.push(match one {
            Configuration::NamedConfiguration { name } => {
                let saved = saved.get_or_insert_with(|| {
                    let mut all = scan_library::load_dir(&scan_library::user_dir()).configs;
                    all.extend(crate::scan_library_builtin::builtins());
                    all
                });
                match saved.iter().find(|c| c.name == name) {
                    Some(config) => config.clone(),
                    None => return bad(format!("unknown scan configuration {name:?}")),
                }
            }
            Configuration::CustomConfiguration { config } => {
                let name = format!("Custom configuration {}", i + 1);
                match scan_library::parse_config(&name, config.as_bytes(), false) {
                    Ok(config) => config,
                    Err(e) => return bad(e.to_string()),
                }
            }
        });
    }
    Ok(out)
}

/// The type an object of the request names, when it does.
fn type_of(value: &Value) -> Option<&str> {
    value.get("type").and_then(Value::as_str)
}

/// The included and the excluded URL prefixes of a simple scope.
fn scope_prefixes(scope: Value) -> Result<(Vec<String>, Vec<String>), Refusal> {
    if let Some(other) = type_of(&scope).filter(|t| *t != "SimpleScope") {
        return bad(format!(
            "a scope of the type {other:?} is not supported, only \"SimpleScope\""
        ));
    }
    let scope: SimpleScope =
        serde_json::from_value(scope).or_else(|e| bad(format!("the scope: {e}")))?;
    let prefixes = |rules: Vec<Prefix>| -> Result<Vec<String>, Refusal> {
        let urls: Result<Vec<_>, _> = rules.iter().map(|rule| prefix_urls(&rule.rule)).collect();
        Ok(urls?.concat())
    };
    Ok((prefixes(scope.include)?, prefixes(scope.exclude)?))
}

/// The URLs a rule stands for: one that names no protocol is for both.
fn prefix_urls(rule: &str) -> Result<Vec<String>, Refusal> {
    let rule = rule.trim();
    let written = if rule.contains("://") {
        vec![rule.to_string()]
    } else {
        vec![format!("http://{rule}"), format!("https://{rule}")]
    };
    // Parsed, so that the host is in lower case, a default port is gone and a
    // bare host ends with "/": "http://a.test" is not a prefix of
    // "http://a.test.example".
    let urls: Option<Vec<String>> = (written.iter())
        .map(|url| web_url(url).map(String::from))
        .collect();
    match urls {
        Some(urls) => Ok(urls),
        None => bad(format!("the scope rule {rule:?} is not a URL prefix")),
    }
}

/// Whether a scan with these prefixes may start at `url`.
fn in_scope(within: &[String], exclude: &[String], url: &str) -> bool {
    let Some(url) = web_url(url).map(String::from) else {
        return false;
    };
    let rules = within
        .iter()
        .filter_map(|prefix| AdvancedScopeRule::from_url(prefix, true))
        .collect();
    let included =
        within.is_empty() || ScopeRules::with_advanced(Vec::new(), rules, true).in_scope(&url);
    included && !crate::exclusions::by_prefix(exclude, &url, None)
}

fn login(logins: Vec<Value>) -> Result<Option<crate::crawl_login::LoginCredentials>, Refusal> {
    let mut logins = logins.into_iter();
    let Some(first) = logins.next() else {
        return Ok(None);
    };
    if logins.next().is_some() {
        return bad("only one application login is supported");
    }
    if let Some(other) = type_of(&first).filter(|t| *t != "UsernameAndPasswordLogin") {
        return bad(format!(
            "an application login of the type {other:?} is not supported, only \"UsernameAndPasswordLogin\""
        ));
    }
    let login: UserLogin = match serde_json::from_value(first) {
        Ok(login) => login,
        // The text of the error can hold the value it is about.
        Err(_) => {
            return bad(
                "an application login has the texts `username` and `password`, and may have a `label`",
            );
        }
    };
    Ok(Some(crate::crawl_login::LoginCredentials {
        username: login.username,
        password: login.password,
    }))
}

/// New scan > Protocol settings (#1027). With "Scan using HTTP & HTTPS" a
/// URL on its scheme's default port also gets its other-scheme twin (after
/// it, once); a URL with an explicit port, or another scheme, is scanned as
/// given. "Scan using my specified protocols" keeps the list as it is.
pub fn with_protocols(urls: Vec<String>, both: bool) -> Vec<String> {
    if !both {
        return urls;
    }
    let mut out: Vec<String> = Vec::new();
    let mut add = |u: String| {
        if !out.iter().any(|o| o.eq_ignore_ascii_case(&u)) {
            out.push(u);
        }
    };
    for u in urls {
        let lower = u.to_ascii_lowercase();
        let (scheme, rest) = if lower.starts_with("https://") {
            ("http://", &u["https://".len()..])
        } else if lower.starts_with("http://") {
            ("https://", &u["http://".len()..])
        } else {
            add(u);
            continue;
        };
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        // A port after the host (and after an IPv6 literal's bracket).
        let has_port = authority
            .rsplit_once(']')
            .map_or(authority, |(_, p)| p)
            .contains(':');
        let twin = (!has_port).then(|| format!("{scheme}{rest}"));
        add(u);
        if let Some(t) = twin {
            add(t);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Refused as a password, and not repeated in the answer.
    const NOT_A_TEXT: u32 = 77_123;

    fn read_json(body: Value) -> Result<ScanRequest, String> {
        let shared = net::Shared::in_memory();
        read(&shared, body.to_string().as_bytes()).map_err(|e| e.to_string())
    }

    fn urls_of(request: &ScanRequest) -> Vec<String> {
        match &request.kind {
            TaskKind::CrawlAudit { urls, audit_only } => {
                assert!(!audit_only);
                urls.clone()
            }
            other => panic!("{}", other.label()),
        }
    }

    #[test]
    fn a_whole_request_becomes_the_settings_of_one_scan() {
        let request = read_json(json!({
            "urls": ["http://a.test/app/"],
            "name": "nightly",
            "scope": {
                "type": "SimpleScope",
                "include": [{"rule": "a.test/app/"}],
                "exclude": [{"rule": "HTTP://A.test:80/app/admin"}]
            },
            "scan_configurations": [{
                "type": "CustomConfiguration",
                "config": "{\"crawler\":{\"crawl_optimization\":{\"maximum_link_depth\":2}}}"
            }],
            "application_logins": [{"username": "u", "password": "p", "label": "main"}],
            "resource_pool": null,
            "protocol_option": "httpAndHttps"
        }))
        .unwrap();
        assert_eq!(request.name, "nightly");
        assert_eq!(
            urls_of(&request),
            ["http://a.test/app/", "https://a.test/app/"]
        );
        let crawl = &request.settings.config.crawl;
        assert_eq!(crawl.within, ["http://a.test/app/", "https://a.test/app/"]);
        assert_eq!(crawl.exclude, ["http://a.test/app/admin"]);
        assert_eq!(crawl.max_depth, 2);
        assert_eq!(crawl.login.as_ref().unwrap().username, "u");
        assert_eq!(request.configurations, ["Custom configuration 1"]);
    }

    #[test]
    fn a_request_with_only_urls_gets_a_name_and_no_limits() {
        let request = read_json(json!({"urls": ["http://a.test/"]})).unwrap();
        assert_eq!(request.name, "REST API scan of http://a.test/");
        let crawl = &request.settings.config.crawl;
        assert!(crawl.within.is_empty() && crawl.exclude.is_empty() && crawl.login.is_none());
    }

    #[test]
    fn what_a_scan_cannot_do_is_refused_with_the_reason() {
        let with = |field: &str, value: Value| {
            let mut body = json!({"urls": ["http://a.test/app/"]});
            body[field] = value;
            read_json(body).err().expect("refused")
        };
        let cases = [
            (
                with("scan_callback", json!({"url": "http://b.test/"})),
                "scan_callback",
            ),
            (with("scop", json!({})), "scop"),
            (
                with("scope", json!({"type": "AdvancedScope", "include": []})),
                "AdvancedScope",
            ),
            (with("scope", json!({"includes": []})), "includes"),
            (
                with("scope", json!({"include": [{"rule": "ftp://a.test/"}]})),
                "ftp://a.test/",
            ),
            (
                with("scope", json!({"include": [{"rule": "http://b.test/"}]})),
                "not in the scope",
            ),
            (
                with("scope", json!({"exclude": [{"rule": "http://a.test/app"}]})),
                "not in the scope",
            ),
            (
                with(
                    "scan_configurations",
                    json!([{"type": "NamedConfiguration", "name": "no such one"}]),
                ),
                "no such one",
            ),
            (
                with(
                    "scan_configurations",
                    json!([{"type": "CustomConfiguration", "config": "["}]),
                ),
                "not valid JSON",
            ),
            (with("resource_pool", json!("no such pool")), "no such pool"),
            (
                with("application_logins", json!([{"type": "RecordedLogin"}])),
                "RecordedLogin",
            ),
            (
                with(
                    "application_logins",
                    json!([{"username": "u", "password": NOT_A_TEXT}]),
                ),
                "`password`",
            ),
            (with("protocol_option", json!("ftp")), "ftp"),
            (with("urls", json!([])), "urls"),
            (with("urls", json!(["a.test"])), "a.test"),
        ];
        for (error, part) in cases {
            assert!(error.contains(part), "{part}: {error}");
            assert!(
                !error.contains(&NOT_A_TEXT.to_string()),
                "a password is not repeated: {error}"
            );
        }
    }

    #[test]
    fn a_rule_for_a_host_is_not_one_for_a_longer_name() {
        let within = prefix_urls("http://a.test").unwrap();
        assert!(in_scope(&within, &[], "http://a.test/x"));
        assert!(!in_scope(&within, &[], "http://a.test.example/x"));
        assert!(!in_scope(&within, &[], "https://a.test/x"));
    }

    #[test]
    fn a_built_in_configuration_is_found_by_its_name() {
        let name = crate::scan_library_builtin::builtins()[0].name.clone();
        let request = read_json(json!({
            "urls": ["http://a.test/"],
            "scan_configurations": [{"type": "NamedConfiguration", "name": name}]
        }))
        .unwrap();
        assert_eq!(request.configurations, [name]);
    }
}
