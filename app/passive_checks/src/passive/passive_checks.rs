// Passive checks (R-04): one registered unit per check, like the active
// registries (`checks::POINT_CHECKS` / `REQUEST_CHECKS`). Each unit has a
// stable id (scan configuration, catalogue), the issue it reports and a run
// function over one request/response pair. The units of the former
// `scan::passive_issues` keep their code and their order, so a response
// raises the same issues as before; Burp ports added in R-04 follow them.
//
// The checks that have no Burp issue type (the WebProbe-only ones) are
// registered too and stay hidden unless "WebProbe extra checks" is on
// (`scan::add_passive_issues`).

use super::js_mining as mining;
use super::pack;
use super::*;

/// One response being checked, with what every unit needs computed once.
pub struct PassiveCtx<'a> {
    pub e: &'a HistEntry,
    pub resp: &'a [u8],
    pub p: util::HttpParts,
    pub req: util::HttpParts,
    pub ok_status: bool,
    pub ct: String,
    /// The first [`MAX_BODY_SCAN`] bytes of the body.
    pub body: &'a [u8],
    /// The first [`MAX_BYTE_SCAN`] bytes of the body, for the checks that go
    /// through the bytes once. `text` and `low` are copies and stay short.
    pub wide: &'a [u8],
    /// `wide` as text, made when a check first asks: borrowed when the
    /// body is UTF-8, which most are.
    pub wide_text: std::cell::OnceCell<std::borrow::Cow<'a, str>>,
    pub binary: bool,
    pub html: bool,
    pub text: String,
    pub low: String,
    /// Cross-response state (`Shared::passive`); `None` where there is no
    /// project (single-exchange checks), and the checks needing it skip.
    pub state: Option<&'a webprobe_scan_state::passive_state::PassiveState>,
    /// Which checks the scan configuration lets run (checks that report
    /// several issue types, like Burp's password tracking, ask per type).
    pub enabled: &'a dyn Fn(&str) -> bool,
    /// S-04: the time the static JavaScript analysis may spend on this
    /// response (the scan configuration's; Burp's default until set).
    pub static_js_budget: std::time::Duration,
    /// S-04: the static analysis findings for this response, computed
    /// once and handed out by the fifteen family units.
    pub static_js: std::cell::OnceCell<Vec<StaticFound>>,
    /// Issues of the password-tracking analysis (burp.Zcn0), computed once
    /// per response and handed out by the three units that report them.
    pub password: std::cell::OnceCell<Vec<ScanIssue>>,
    /// The page's links, parsed once and shared by the checks that read
    /// them (see `pack::links`).
    pub links: std::cell::OnceCell<Vec<super::pack::Link>>,
    /// #1695: the content-type statements (`mime_issues`), computed once
    /// for the four units that report them.
    pub mime: std::cell::OnceCell<Vec<CheckDef>>,
    /// #1695: the request's parameters (`pack::request_params`), built
    /// once for the checks that read them.
    pub params: std::cell::OnceCell<Vec<super::pack::Param>>,
    /// NX-11: the script this response carries, taken out once for the
    /// mining checks.
    pub script: std::cell::OnceCell<Option<super::js_mining::Script>>,
}

impl<'a> PassiveCtx<'a> {
    pub fn new(
        e: &'a HistEntry,
        resp: &'a [u8],
        state: Option<&'a webprobe_scan_state::passive_state::PassiveState>,
        enabled: &'a dyn Fn(&str) -> bool,
    ) -> Self {
        let p = util::parse_http(resp);
        let req = util::parse_http(&e.req_raw);
        let ok_status = p.status.starts_with('2') || p.status.starts_with('3');
        let ct = util::get_header(&p.headers, "Content-Type").unwrap_or_default();
        let body = body_slice(resp, p.head_len);
        let binary = is_binary(&ct, body);
        let html = is_document(&ct) && !binary;
        let text = if binary {
            String::new()
        } else {
            String::from_utf8_lossy(body).into_owned()
        };
        let low = text.to_ascii_lowercase();
        PassiveCtx {
            e,
            resp,
            wide: wide_body_slice(resp, p.head_len),
            wide_text: std::cell::OnceCell::new(),
            p,
            req,
            ok_status,
            ct,
            body,
            binary,
            html,
            text,
            low,
            state,
            enabled,
            static_js_budget: std::time::Duration::from_secs(
                webprobe_js_static::js_static::report::DEFAULT_SECONDS,
            ),
            static_js: std::cell::OnceCell::new(),
            password: std::cell::OnceCell::new(),
            links: std::cell::OnceCell::new(),
            mime: std::cell::OnceCell::new(),
            params: std::cell::OnceCell::new(),
            script: std::cell::OnceCell::new(),
        }
    }
}

/// A registered passive check.
pub struct PassiveCheck {
    /// The registration record: stable id, the issue it reports and its
    /// fixed severity/confidence (AR-10 / F14).
    pub def: CheckDef,
    pub run: fn(&PassiveCtx, &mut Vec<ScanIssue>),
}

impl PassiveCheck {
    /// Stable id (scan configuration, catalogue, tests).
    pub fn id(&self) -> &'static str {
        self.def.id
    }

    /// The one metadata record every check kind exposes.
    pub fn meta(&self) -> CheckMeta {
        self.def.meta()
    }
}

macro_rules! unit {
    ($c:expr_2021, $run:expr_2021) => {
        PassiveCheck { def: $c, run: $run }
    };
}

macro_rules! static_js {
    ($n:literal) => {
        PassiveCheck {
            def: CheckDef {
                id: webprobe_js_static::js_static::report::CHECKS[$n].id,
                name: webprobe_js_static::js_static::report::CHECKS[$n].name,
                sev: webprobe_js_static::js_static::report::CHECKS[$n].sev,
                confidence: webprobe_js_static::js_static::report::CHECKS[$n].confidence,
            },
            run: |cx, v| static_js_issues($n, cx, v),
        }
    };
}

/// One static-analysis finding: for this response, or for `page`, an
/// earlier page that was waiting for the script in this response.
pub struct StaticFound {
    issue: webprobe_js_static::js_static::report::StaticIssue,
    page: Option<HistEntry>,
}

/// Analyse `response`, the page at `page_url`, with the external scripts
/// `state` has seen. Returns the issues and the script URLs not seen yet.
/// `parts` is `util::parse_http(response)`.
fn static_js_page(
    state: &webprobe_scan_state::passive_state::PassiveState,
    page_url: &str,
    response: &[u8],
    parts: &util::HttpParts,
    budget: std::time::Duration,
) -> (
    Vec<webprobe_js_static::js_static::report::StaticIssue>,
    Vec<String>,
) {
    let mut waiting: Vec<String> = Vec::new();
    let issues = webprobe_js_static::js_static::report::analyse_page_parsed(
        response,
        parts,
        &mut |src| {
            let url = webprobe_js_static::js_static::resolve(page_url, src)?;
            match state.script(&url) {
                Some(text) => Some((url, text.to_string())),
                None => {
                    if !waiting.contains(&url) {
                        waiting.push(url);
                    }
                    None
                }
            }
        },
        budget,
    );
    (issues, waiting)
}

/// S-04: every static-analysis finding this response gives. A page is
/// analysed with the external scripts seen so far and kept if some are
/// missing; a script response is analysed on its own, remembered, and the
/// pages that were waiting for it are analysed again (research §1.2: an
/// external script is a unit of its page's program).
fn static_js_found(cx: &PassiveCtx) -> Vec<StaticFound> {
    use webprobe_js_static::js_static::report;
    let budget = cx.static_js_budget;
    let own = |issues: Vec<report::StaticIssue>| {
        issues
            .into_iter()
            .map(|issue| StaticFound { issue, page: None })
            .collect::<Vec<_>>()
    };
    let Some((state, url)) = cx
        .state
        .zip(webprobe_scan_state::passive_state::url_of(cx.e))
    else {
        return own(report::analyse_within_parsed(cx.resp, &cx.p, budget));
    };
    if let Some(text) = webprobe_js_static::js_static::script_text_parsed(cx.resp, &cx.p) {
        let mut out = own(report::analyse_within_parsed(cx.resp, &cx.p, budget));
        if !cx.ok_status {
            return out;
        }
        for mut page in state.script_seen(&url, &text) {
            let (Some(response), Some(page_url)) = (
                page.entry.resp_raw.as_deref(),
                webprobe_scan_state::passive_state::url_of(&page.entry),
            ) else {
                continue;
            };
            let parts = util::parse_http(response);
            let (issues, _) = static_js_page(state, &page_url, response, &parts, budget);
            for issue in issues {
                if page.reported.insert((issue.family, issue.ident.clone())) {
                    out.push(StaticFound {
                        issue,
                        page: Some(page.entry.clone()),
                    });
                }
            }
            state.page_waits(page);
        }
        return out;
    }
    let (issues, waiting) = static_js_page(state, &url, cx.resp, &cx.p, budget);
    if !waiting.is_empty() {
        state.page_waits(webprobe_scan_state::passive_state::WaitingPage {
            entry: cx.e.clone(),
            waiting,
            reported: issues.iter().map(|i| (i.family, i.ident.clone())).collect(),
        });
    }
    own(issues)
}

/// S-04: the static JavaScript analysis findings of one DOM issue family
/// for this response, as scanner issues.
fn static_js_issues(family: usize, cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    let found = cx.static_js.get_or_init(|| static_js_found(cx));
    for f in found.iter().filter(|f| f.issue.family == family) {
        let found = &f.issue;
        let mut issue = mk(
            found.sev,
            &found.name,
            f.page.as_ref().unwrap_or(cx.e),
            found.detail.clone(),
        );
        issue.confidence = found.confidence.into();
        issue.ident = found.ident.clone();
        if let Some(page) = &f.page {
            issue.evidence = vec![ScanEvidence::new(&page.req_raw, page.resp_raw.as_deref())];
        }
        v.push(issue);
    }
}

/// Every passive check, in run (and report) order.
pub static PASSIVE_CHECKS: &[PassiveCheck] = &[
    unit!(CH_CSRF, csrf_form_token),
    unit!(CH_CT_MISSING, |cx, v| mime(cx, v, CH_CT_MISSING)),
    unit!(CH_CT_MULTI, |cx, v| mime(cx, v, CH_CT_MULTI)),
    unit!(pack::CH_CT_MISSTATED, pack::content_type_misstated),
    unit!(CH_HTML_NO_CHARSET, |cx, v| mime(cx, v, CH_HTML_NO_CHARSET)),
    unit!(CH_HTML_BAD_CHARSET, |cx, v| mime(
        cx,
        v,
        CH_HTML_BAD_CHARSET
    )),
    unit!(CH_OPENAPI_PASSIVE, openapi),
    unit!(CH_GRAPHQL_ENDPOINT_FOUND, graphql_endpoint_found),
    unit!(CH_API_SENSITIVE_FIELDS, api_sensitive_fields),
    unit!(CH_CLEARTEXT, unencrypted),
    unit!(CH_FRAME, frameable),
    unit!(CH_HSTS, hsts),
    unit!(CH_CSP, csp_missing),
    unit!(CH_XCTO, xcto),
    unit!(CH_REFERRER, referrer_policy),
    unit!(CH_PERMISSIONS, permissions_policy),
    unit!(CH_SERVER, server_version),
    unit!(CH_XPB, x_powered_by),
    unit!(CH_ASPNET, aspnet_version),
    unit!(CH_COOKIE_SECURE, |cx, v| pack::cookie_flag(cx, v, true)),
    unit!(CH_COOKIE_HTTPONLY, |cx, v| pack::cookie_flag(cx, v, false)),
    unit!(CH_COOKIE_SAMESITE, |cx, v| cookie_flags(
        cx,
        v,
        CH_COOKIE_SAMESITE
    )),
    unit!(CH_COOKIE_SAMESITE_NONE, |cx, v| cookie_flags(
        cx,
        v,
        CH_COOKIE_SAMESITE_NONE
    )),
    unit!(CH_COOKIE_PREFIX, cookie_prefix),
    unit!(CH_SESSION_SAMESITE, session_samesite),
    unit!(pack::CH_JWT_IN_URL, pack::jwt_in_url),
    unit!(pack::CH_DB_CONNECTION_URI, pack::db_connection_uri),
    unit!(pack::CH_REACT2SHELL_VERSION, pack::react2shell_version),
    unit!(CH_CORS_WILDCARD_CREDS, |cx, v| cors(
        cx,
        v,
        CH_CORS_WILDCARD_CREDS
    )),
    unit!(CH_CORS_WILDCARD, |cx, v| cors(cx, v, CH_CORS_WILDCARD)),
    unit!(CH_CORS_NULL, |cx, v| cors(cx, v, CH_CORS_NULL)),
    unit!(CH_CORS_CREDS, |cx, v| cors(cx, v, CH_CORS_CREDS)),
    unit!(CH_CORS_REFLECT, |cx, v| cors(cx, v, CH_CORS_REFLECT)),
    unit!(CH_REDIRECT_COOKIE, redirect_cookie),
    unit!(CH_CACHE, cacheable_https),
    PassiveCheck {
        def: CheckDef {
            id: "passive.error-signatures",
            name: "Error message or stack trace in response (WebProbe)",
            sev: "medium",
            confidence: "Firm",
        },
        run: error_signatures,
    },
    PassiveCheck {
        def: CheckDef {
            id: "passive.html-comment-secrets",
            name: "Secret reference in HTML comment (WebProbe)",
            sev: "info",
            confidence: "Firm",
        },
        run: comment_secrets,
    },
    unit!(CH_GIT, git_exposed),
    unit!(CH_ENV, env_exposed),
    unit!(CH_METRICS, metrics_exposed),
    unit!(CH_DIR_LISTING, directory_listing),
    unit!(CH_ROBOTS, robots),
    unit!(CH_EMAIL, |cx, v| disclosure(cx, v, CH_EMAIL)),
    unit!(CH_PRIVATE_IP, |cx, v| disclosure(cx, v, CH_PRIVATE_IP)),
    unit!(CH_CREDIT_CARD, |cx, v| disclosure(cx, v, CH_CREDIT_CARD)),
    unit!(CH_MIXED, mixed_content),
    unit!(CH_LOGIN_HTTP, cleartext_password),
    unit!(CH_AUTOCOMPLETE, password_autocomplete),
    // R-04: Burp ports.
    unit!(
        crate::scan::csp::CSP_NOT_ENFORCED,
        crate::scan::csp::run_not_enforced
    ),
    unit!(
        crate::scan::csp::CSP_UNTRUSTED_SCRIPTS,
        crate::scan::csp::run_untrusted_scripts
    ),
    unit!(
        crate::scan::csp::CSP_UNTRUSTED_STYLES,
        crate::scan::csp::run_untrusted_styles
    ),
    unit!(
        crate::scan::csp::CSP_ALLOWLISTED_SCRIPTS,
        crate::scan::csp::run_allowlisted_scripts
    ),
    unit!(
        crate::scan::csp::CSP_CLICKJACKING,
        crate::scan::csp::run_clickjacking
    ),
    unit!(
        crate::scan::csp::CSP_FORM_HIJACKING,
        crate::scan::csp::run_form_hijacking
    ),
    unit!(
        crate::scan::csp::CSP_MALFORMED,
        crate::scan::csp::run_malformed
    ),
    unit!(CH_PASSWORD_GET, password_get),
    unit!(CH_PRIVATE_KEY, private_key),
    // R-09: Burp's passive JWT checks.
    unit!(CH_JWT_WEAK_SECRET, jwt_weak_secret),
    unit!(CH_JWT_PRIVATE_KEY, jwt_private_key),
    unit!(CH_SSN, ssn),
    // S-04: static JavaScript analysis, one unit per DOM issue family.
    static_js!(0),
    static_js!(1),
    static_js!(2),
    static_js!(3),
    static_js!(4),
    static_js!(5),
    static_js!(6),
    static_js!(7),
    static_js!(8),
    static_js!(9),
    static_js!(10),
    static_js!(11),
    static_js!(12),
    static_js!(13),
    static_js!(14),
    unit!(
        crate::scan::retirejs::CH_VULNERABLE_JS,
        crate::scan::retirejs::run
    ),
    // #2090: versions looked up in the CVE List.
    unit!(
        crate::scan::known_cves::CH_KNOWN_CVES,
        crate::scan::known_cves::run
    ),
    // R-04 second pass.
    unit!(pack::CH_SESSION_TOKEN_URL, pack::session_token_in_url),
    unit!(pack::CH_DUPLICATE_COOKIES, pack::duplicate_cookies),
    unit!(pack::CH_CROSS_DOMAIN_SCRIPT, pack::cross_domain_script),
    unit!(pack::CH_CROSS_DOMAIN_POST, pack::cross_domain_post),
    unit!(pack::CH_FILE_UPLOAD, pack::file_upload),
    unit!(pack::CH_LONG_REDIRECT, pack::long_redirection),
    unit!(pack::CH_REFERER_LEAK, pack::cross_domain_referer),
    unit!(pack::CH_BASE64_PARAM, pack::base64_parameter),
    unit!(pack::CH_SQL_STATEMENT, pack::sql_statement),
    unit!(pack::CH_VIEWSTATE_MAC, pack::viewstate_without_mac),
    unit!(pack::CH_COOKIE_PARENT_DOMAIN, pack::cookie_parent_domain),
    unit!(pack::CH_PASSWORD_URL_QUERY, |cx, v| pack::passwords(
        cx,
        v,
        pack::CH_PASSWORD_URL_QUERY
    )),
    unit!(pack::CH_PASSWORD_LATER, |cx, v| pack::passwords(
        cx,
        v,
        pack::CH_PASSWORD_LATER
    )),
    unit!(pack::CH_PASSWORD_COOKIE, |cx, v| pack::passwords(
        cx,
        v,
        pack::CH_PASSWORD_COOKIE
    )),
    unit!(pack::CH_SOURCE_CODE, pack::source_code),
    unit!(pack::CH_SERIALIZED, pack::serialized_object),
    unit!(pack::CH_DB_CONNECTION, pack::db_connection_string),
    // NX-11: script mining (WebProbe's own).
    unit!(mining::CH_JS_SECRETS, mining::secrets),
    unit!(mining::CH_JS_SOURCE_MAP, mining::source_map),
    unit!(mining::CH_JS_NPM_PACKAGES, mining::npm_packages),
    unit!(mining::CH_JS_CLOUD_URLS, mining::cloud_urls),
    unit!(mining::CH_JS_SUBDOMAINS, mining::subdomains),
    unit!(mining::CH_JS_ENDPOINTS, mining::endpoints),
];

/// Every passive check's metadata, derived from [`PASSIVE_CHECKS`] (AR-10 /
/// F14): the registry is the only list, so a new check cannot be missing
/// from the catalogue. One record per registered unit, in run order.
pub fn check_library() -> &'static [CheckDef] {
    static LIBRARY: std::sync::OnceLock<Vec<CheckDef>> = std::sync::OnceLock::new();
    LIBRARY
        .get_or_init(|| PASSIVE_CHECKS.iter().map(|c| c.def).collect())
        .as_slice()
}

/// Run every check `enabled` lets through on one exchange.
pub fn run_passive(e: &HistEntry, enabled: &dyn Fn(&str) -> bool) -> Vec<ScanIssue> {
    run_passive_in(e, enabled, None)
}

/// [`run_passive`] with the project's cross-response state.
pub fn run_passive_in(
    e: &HistEntry,
    enabled: &dyn Fn(&str) -> bool,
    state: Option<&webprobe_scan_state::passive_state::PassiveState>,
) -> Vec<ScanIssue> {
    let default =
        std::time::Duration::from_secs(webprobe_js_static::js_static::report::DEFAULT_SECONDS);
    run_passive_budgeted(e, enabled, state, default)
}

/// [`run_passive_in`] with the scan configuration's static JavaScript
/// analysis time per item.
pub fn run_passive_budgeted(
    e: &HistEntry,
    enabled: &dyn Fn(&str) -> bool,
    state: Option<&webprobe_scan_state::passive_state::PassiveState>,
    static_js_budget: std::time::Duration,
) -> Vec<ScanIssue> {
    let mut v: Vec<ScanIssue> = Vec::new();
    let Some(resp) = &e.resp_raw else { return v };
    let mut cx = PassiveCtx::new(e, resp, state, enabled);
    cx.static_js_budget = static_js_budget;
    for c in PASSIVE_CHECKS {
        if enabled(c.id()) {
            (c.run)(&cx, &mut v);
        }
    }
    v
}

// ---------------------------------------------------------------- units

/// burp.Zgo1 (PASSWORD_SUBMITTED_USING_GET_METHOD): Certain, Low (Zrh
/// bytes 3 / 2).
pub const CH_PASSWORD_GET: CheckDef = CheckDef {
    id: "passive.password-get",
    name: "Password submitted using GET method",
    sev: "low",
    confidence: "Certain",
};

pub use webprobe_support::html_forms::{Form, attr, forms};

/// The page's URL and a form action resolved against it.
pub fn page_url(e: &HistEntry) -> String {
    let scheme = if e.https { "https" } else { "http" };
    let default = if e.https { 443 } else { 80 };
    let host = if e.port == default || e.port == 0 {
        e.host.clone()
    } else {
        format!("{}:{}", e.host, e.port)
    };
    if util::is_absolute_url(&e.path) {
        e.path.clone()
    } else {
        format!("{scheme}://{host}{}", e.path)
    }
}

pub use webprobe_support::html_forms::resolve_action as resolve;

/// burp.Zum_ (PRIVATE_KEY_DISCLOSED): Certain, Info.
pub const CH_PRIVATE_KEY: CheckDef = CheckDef {
    id: "passive.private-key-disclosed",
    name: "Private key disclosed",
    sev: "info",
    confidence: "Certain",
};
/// burp.Zcuc (SOCIAL_SECURITY_NUMBERS_DISCLOSED): Tentative, Info.
pub const CH_SSN: CheckDef = CheckDef {
    id: "passive.ssn-disclosed",
    name: "Social security numbers disclosed",
    sev: "info",
    confidence: "Tentative",
};

/// Case-insensitive search for lowercase `needle` in `hay[from..to]`.
fn find_ci(hay: &[u8], needle: &[u8], from: usize, to: usize) -> Option<usize> {
    let to = to.min(hay.len());
    if from >= to || to - from < needle.len() {
        return None;
    }
    (from..=to - needle.len()).find(|&i| {
        hay[i..i + needle.len()]
            .iter()
            .zip(needle)
            .all(|(a, b)| a.to_ascii_lowercase() == *b)
    })
}

/// burp.Zsdw.ZT: the words of a marker in order, the first anywhere from
/// `from`, each next one starting within 20 + its length of the previous
/// one's start. Returns (start of the first word, end of the last).
fn pem_marker(hay: &[u8], words: &[&[u8]], from: usize) -> Option<(usize, usize)> {
    let first = find_ci(hay, words[0], from, hay.len())?;
    let mut at = first;
    for w in &words[1..] {
        at = find_ci(hay, w, at, at + 20 + w.len())?;
    }
    Some((first, at + words[words.len() - 1].len()))
}

/// burp.Zsdw.Zd + ZU: the base64 runs longer than 20 between the markers
/// add up to at least 200 characters. A run is base64 characters with `=`
/// only in its last two places (burp.Zhj.ZU).
fn pem_body(hay: &[u8], mut a: usize, b: usize) -> bool {
    while a < b && !(hay[a].is_ascii_alphabetic() || hay[a] == b'/' || hay[a] == b'+') {
        a += 1;
    }
    let mut total = 0;
    while a < b {
        let mut z = a;
        let mut padding = None;
        loop {
            z += 1;
            if z >= b {
                break;
            }
            let c = hay[z - 1];
            if c == b'=' {
                padding.get_or_insert(z - 1);
            } else if !(c.is_ascii_alphanumeric() || c == b'+' || c == b'/') {
                break;
            }
            if padding.is_some_and(|p| p + 2 < z) {
                break;
            }
        }
        if z - a > 20 {
            total += z - 1 - a;
        }
        a = z;
    }
    total >= 200
}

/// Private key disclosed (burp.Zsdw.ZS, text burp.Zwuv): a BEGIN … PRIVATE
/// … KEY marker, then an END … PRIVATE … KEY marker, with at least 200
/// base64 characters between them. Burp stops at the first marker it
/// cannot complete.
fn private_key(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    let hay = &cx.resp[..cx.resp.len().min(cx.p.head_len + MAX_BYTE_SCAN)];
    let mut at = 0;
    let mut found = false;
    while at < hay.len() {
        let Some((_, begin_end)) = pem_marker(hay, &[b"begin", b"private", b"key"], at) else {
            break;
        };
        let Some((end_start, end_end)) = pem_marker(hay, &[b"end", b"private", b"key"], begin_end)
        else {
            break;
        };
        found |= pem_body(hay, begin_end, end_start);
        at = end_end;
    }
    if found {
        v.push(mk_check(
            CH_PRIVATE_KEY,
            cx.e,
            "The response appears to contain a cryptographic private key.",
        ));
    }
}

/// burp.Zwg_: the existing exchange carries a GraphQL query and a parsed
/// GraphQL response. No probe is sent (Information, Certain).
pub const CH_GRAPHQL_ENDPOINT_FOUND: CheckDef = CheckDef {
    id: "passive.graphql-endpoint-found",
    name: "GraphQL endpoint found",
    sev: "info",
    confidence: "Certain",
};

fn graphql_endpoint_found(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    if crate::scan::graphql_query_parsed(&cx.e.req_raw, &cx.req).is_some()
        && crate::scan::graphql_response_body(&cx.resp[cx.p.head_len.min(cx.resp.len())..])
            .is_some()
    {
        v.push(mk_check(
            CH_GRAPHQL_ENDPOINT_FOUND,
            cx.e,
            "The request and response identify a GraphQL endpoint.",
        ));
    }
}

/// WebProbe's own (Akto's "excessive data exposure", OWASP API3): a JSON
/// response with fields that should never leave the server, filled in.
pub const CH_API_SENSITIVE_FIELDS: CheckDef = CheckDef {
    id: "passive.api-sensitive-fields",
    name: "Sensitive fields in API response",
    sev: "low",
    confidence: "Firm",
};

/// Field names (lower case, `_` and `-` dropped) that should not be in an
/// API response.
const SENSITIVE_FIELDS: &[&str] = &[
    "password",
    "passwd",
    "passwordhash",
    "hashedpassword",
    "passwordsalt",
    "pwdhash",
    "clientsecret",
    "apisecret",
    "secretkey",
    "privatekey",
    "awssecretaccesskey",
    "ssn",
    "socialsecuritynumber",
    "creditcard",
    "creditcardnumber",
    "cardnumber",
    "ccnumber",
    "cvv",
    "cvc",
    "cardcvv",
    "pincode",
    "mfasecret",
    "totpsecret",
    "otpsecret",
    "resettoken",
    "passwordresettoken",
];

/// The JSON paths of filled-in sensitive fields in `v` (at most `cap`).
pub fn sensitive_paths(v: &serde_json::Value, path: &str, out: &mut Vec<String>, cap: usize) {
    if out.len() >= cap {
        return;
    }
    match v {
        serde_json::Value::Object(m) => {
            for (k, child) in m {
                let here = format!("{path}.{k}");
                let norm: String = k
                    .chars()
                    .filter(|c| *c != '_' && *c != '-')
                    .collect::<String>()
                    .to_ascii_lowercase();
                let filled = match child {
                    serde_json::Value::String(s) => {
                        !s.trim().is_empty()
                            && !s.chars().all(|c| matches!(c, '*' | 'x' | 'X' | '•' | '-'))
                    }
                    serde_json::Value::Number(_) => true,
                    _ => false,
                };
                if SENSITIVE_FIELDS.contains(&norm.as_str()) && filled {
                    out.push(here);
                    if out.len() >= cap {
                        return;
                    }
                } else {
                    sensitive_paths(child, &here, out, cap);
                }
            }
        }
        serde_json::Value::Array(a) => {
            for (i, child) in a.iter().enumerate().take(50) {
                sensitive_paths(child, &format!("{path}[{i}]"), out, cap);
            }
        }
        _ => {}
    }
}

fn api_sensitive_fields(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    if !cx.ok_status || !cx.ct.contains("json") {
        return;
    }
    let Ok(doc) = serde_json::from_slice::<serde_json::Value>(cx.body) else {
        return;
    };
    let mut paths = Vec::new();
    sensitive_paths(&doc, "$", &mut paths, 10);
    if paths.is_empty() {
        return;
    }
    v.push(mk_check(
        CH_API_SENSITIVE_FIELDS,
        cx.e,
        format!(
            "The JSON response fills in fields that should not leave the server: {}. An API should return only what its client needs (OWASP API3: excessive data exposure); secrets, password hashes and full card or identity numbers are worth an attacker's time even when the client does not show them.",
            paths
                .iter()
                .map(|p| format!("<b>{}</b>", util::html_encode(p)))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    ));
}

/// burp.Zblw (PPR_JwtWeakHmacSecret; Zmir.Zn: Certain, High): an HS256/384/
/// 512 JWT in the request signed with a key from Burp's secret list.
pub const CH_JWT_WEAK_SECRET: CheckDef = CheckDef {
    id: "passive.jwt-weak-hmac-secret",
    name: "JWT weak HMAC secret",
    sev: "high",
    confidence: "Certain",
};
/// burp.Zs73 (PPR_JwtPrivateKeyDisclosure; Zmir.ZK: Certain, High): a request
/// JWT whose "jwk" header holds a private key, echoed in the response.
pub const CH_JWT_PRIVATE_KEY: CheckDef = CheckDef {
    id: "passive.jwt-private-key-disclosed",
    name: "JWT private key disclosed",
    sev: "high",
    confidence: "Certain",
};

/// Tokens already tried against the secret list (Burp's Zbpi dedupe), so
/// one token seen in many requests is brute-forced once.
fn jwt_tried(raw: &str) -> bool {
    static TRIED: webprobe_support::sync::Mutex<Vec<String>> =
        webprobe_support::sync::Mutex::new(Vec::new());
    let mut t = TRIED.lock();
    if t.iter().any(|x| x == raw) {
        return true;
    }
    if t.len() >= 4096 {
        t.drain(..2048);
    }
    t.push(raw.to_string());
    false
}

fn jwt_weak_secret(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    // Making the secrets of the host is not worth it without a token.
    if find_bytes(cx.resp, b"eyJ").is_none() && find_bytes(&cx.e.req_raw, b"eyJ").is_none() {
        return;
    }
    let named = webprobe_support::jwt::host_secrets(&cx.e.host);
    let secrets = webprobe_support::jwt::secrets().iter().chain(&named);
    jwt_weak_secret_with(cx, v, secrets.map(String::as_str), true);
}

/// The weak-secret check with a given candidate list (the seam tests use).
pub fn jwt_weak_secret_with<'a>(
    cx: &PassiveCtx,
    v: &mut Vec<ScanIssue>,
    candidates: impl Iterator<Item = &'a str> + Clone,
    dedupe: bool,
) {
    // Tokens the request carries, then tokens the response hands out (a
    // login or token endpoint's body).
    let mut tokens = webprobe_support::jwt::tokens_in_request(&cx.req, &cx.e.req_raw);
    for w in cx
        .text
        .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
        .filter(|w| w.starts_with("eyJ"))
        .take(20)
    {
        if let Some(t) = webprobe_support::jwt::Jwt::parse(w)
            && !tokens.iter().any(|x| x.raw == t.raw)
        {
            tokens.push(t);
        }
    }
    for t in tokens {
        if !matches!(t.alg().as_str(), "HS256" | "HS384" | "HS512") || (dedupe && jwt_tried(&t.raw))
        {
            continue;
        }
        if let Some(secret) = webprobe_support::jwt::weak_secret(&t, candidates.clone()) {
            // Zwfx.Zf (JWT_WEAK_HMAC_SECRET).
            v.push(mk_check(CH_JWT_WEAK_SECRET, cx.e, format!("<p>Detected a JWT signed using a well-known HMAC secret key. The key used was <b>{}</b>.</p>", util::html_encode(&secret))));
        }
    }
}

fn jwt_private_key(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    // A JWK Set in the response that publishes private key material: the
    // keys tokens are signed with.
    if cx.ok_status
        && let Some(private) = super::jwk_set_private_material(cx.body)
        && !private.is_empty()
    {
        v.push(mk_check(CH_JWT_PRIVATE_KEY, cx.e, "The response is a JSON Web Key (JWK) Set that includes private key material (such as the RSA \"d\", \"p\" and \"q\" members). Anyone who reads it can sign arbitrary JWTs that the application will trust."));
        return;
    }
    for t in webprobe_support::jwt::tokens_in_request(&cx.req, &cx.e.req_raw) {
        if t.jwk_has_private_key() && find_bytes(cx.resp, t.raw.as_bytes()).is_some() {
            // Burp's text (Zwf7.c) was not recovered: WebProbe's wording.
            v.push(mk_check(CH_JWT_PRIVATE_KEY, cx.e, "The request contains a JWT whose \"jwk\" header holds a private key, and the token appears in the response."));
            return;
        }
    }
}

fn find_bytes(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// burp.Zi9q.Zx: social security numbers `ddd-dd-dddd` (or with spaces),
/// starting after a non-alphanumeric character, not followed by one, the
/// two separators equal, not part of a longer separated chain, area 1..899
/// but not 666, group and serial not zero, and not the 078-05-1120 sample.
/// Each number once, in the order found, and no more than `most`: the
/// search ends at the one after, which is not returned but said.
fn find_ssns(b: &[u8], most: usize) -> (Vec<String>, bool) {
    let n = b.len();
    let digit = |i: usize| i < n && b[i].is_ascii_digit();
    let sep = |i: usize| i < n && (b[i] == b' ' || b[i] == b'-');
    let num = |a: usize, l: usize| {
        std::str::from_utf8(&b[a..a + l])
            .ok()
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0)
    };
    let mut out: Vec<String> = Vec::new();
    let mut seen: std::collections::HashSet<&[u8]> = std::collections::HashSet::new();
    let mut boundary = true;
    let mut i = 0;
    while i + 10 < n {
        let c = b[i];
        if boundary && c.is_ascii_digit() {
            // ddd?dd?dddd, the separators at offsets 3 and 6.
            let mut j = i;
            let mut whole = true;
            for k in 1..11 {
                j = i + k;
                if !(if k == 3 || k == 6 { sep(j) } else { digit(j) }) {
                    whole = false;
                    break;
                }
            }
            if whole {
                j = i + 11;
                let s = b[i + 3];
                let ok = (j == n || !b[j].is_ascii_alphanumeric())
                    && b[i + 6] == s
                    && !(i > 2 && b[i - 1] == s && b[i - 2].is_ascii_digit())
                    && !(n > i + 12 && b[i + 11] == s && b[i + 12].is_ascii_digit())
                    && {
                        let (area, group, serial) = (num(i, 3), num(i + 4, 2), num(i + 7, 4));
                        area > 0
                            && area < 900
                            && area != 666
                            && group > 0
                            && serial > 0
                            && (area, group, serial) != (78, 5, 1120)
                    };
                if ok && seen.insert(&b[i..j]) {
                    if out.len() == most {
                        return (out, true);
                    }
                    out.push(String::from_utf8_lossy(&b[i..j]).into_owned());
                }
            }
            boundary = false;
            i = j;
            continue;
        }
        boundary = !c.is_ascii_alphanumeric();
        i += 1;
    }
    (out, false)
}

/// How many social security numbers of one response are reported. An export
/// of a customer table has one in every record: each would be an issue of
/// its own, and a list of thousands of them says no more than the first
/// hundred do.
pub const MAX_SSNS: usize = 100;

/// Social security numbers disclosed (burp.Zbdp.checkForSSNs, text
/// burp.Zwvk): the body is searched; one issue per number, keyed by it
/// (Zcuc.Zm sets PERVASIVE_ISSUE_IDENTIFIER to the number). The first
/// [`MAX_SSNS`] of a response are reported, and the last of them says when
/// there are more.
fn ssn(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    let (found, more) = find_ssns(cx.wide, MAX_SSNS);
    let last = found.len().saturating_sub(1);
    for (n, s) in found.into_iter().enumerate() {
        let mut detail = format!(
            "The following social security number was disclosed in the response:<ul><li>{}</li></ul>",
            util::html_encode(&s)
        );
        if more && n == last {
            detail.push_str(&format!(
                "The response has more social security numbers than these {MAX_SSNS}. The others are not reported one by one."
            ));
        }
        let mut i = mk_check(CH_SSN, cx.e, detail);
        i.ident = s;
        v.push(i);
    }
}

/// Password submitted using GET method (burp.Zxro.ZQ, text burp.Zwun): a
/// form with named password fields that submits with GET; one issue per
/// form.
fn password_get(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    if !cx.html {
        return;
    }
    let base = page_url(cx.e);
    for f in forms(&cx.text, &cx.low) {
        if !f.method_get || f.passwords.is_empty() {
            continue;
        }
        let mut t = String::from(
            "The page contains a form with the following action URL, which is submitted using the GET method:<ul><li>",
        );
        t.push_str(&util::html_encode(&resolve(&base, &f.action)));
        t.push_str("</li></ul>The form contains the following password ");
        t.push_str(if f.passwords.len() == 1 {
            "field"
        } else {
            "fields"
        });
        t.push_str(":<ul>");
        let mut seen: Vec<&String> = Vec::new();
        for p in &f.passwords {
            if !seen.contains(&p) {
                seen.push(p);
                t.push_str(&format!("<li>{}</li>", util::html_encode(p)));
            }
        }
        t.push_str("</ul>");
        v.push(mk_check(CH_PASSWORD_GET, cx.e, t));
    }
}

/// CSRF: a password-bearing POST form without an anti-CSRF token field
/// (burp.Zbjf SCANNER_ACTIVE_CHECKS_CSRF; passive variant of the family).
/// Only a body that a form of another site can send: a browser asks the server
/// before it sends JSON across origins.
fn csrf_form_token(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    let e = cx.e;
    let kind = util::get_header(&cx.req.headers, "Content-Type").unwrap_or_default();
    let kind = kind.split(';').next().unwrap_or_default().trim();
    let of_a_form = [
        "",
        "application/x-www-form-urlencoded",
        "multipart/form-data",
        "text/plain",
    ];
    if !of_a_form.iter().any(|form| kind.eq_ignore_ascii_case(form)) {
        return;
    }
    let req_body =
        String::from_utf8_lossy(body_slice(&e.req_raw, cx.req.head_len.min(e.req_raw.len())))
            .to_lowercase();
    let method_post = cx
        .req
        .first
        .trim_start()
        .to_ascii_uppercase()
        .starts_with("POST");
    if method_post && req_body.contains("password") {
        let has_token = ["csrf", "token", "nonce", "authenticity"]
            .iter()
            .any(|t| req_body.contains(t));
        if !has_token {
            v.push(mk_check(CH_CSRF, e, "POST body carries a password field but no anti-CSRF token field name (csrf/token/nonce/authenticity)."));
        }
    }
}

/// Content type / charset (burp.Zf9p, PPR_MisstatedMimeType): skipped for
/// redirects; known charsets are Zf9p.ZY (runtime-dumped). One unit per
/// issue, each in mime_issues' own order.
fn mime(cx: &PassiveCtx, v: &mut Vec<ScanIssue>, which: CheckDef) {
    let issues = cx
        .mime
        .get_or_init(|| crate::scan::passive_library::mime_issues_parsed(cx.resp, &cx.p));
    for i in issues.iter().copied().filter(|i| i.id == which.id) {
        let mut issue = mk_check(
            i,
            cx.e,
            match i.id {
                "passive.html-no-charset" => {
                    "The response states the content type as HTML but does not specify a character set."
                }
                "passive.html-unrecognized-charset" => {
                    "The response specifies a character set that is not a recognized standard one."
                }
                "passive.content-type-missing" => {
                    "The response does not contain a Content-Type header."
                }
                _ => "The response contains multiple Content-Type statements.",
            },
        );
        issue.confidence = "Certain".into();
        v.push(issue);
    }
    if let Some(detail) =
        crate::scan::passive_library::mime_extra_parsed(cx.resp, &cx.p, issues, which.id)
    {
        // WebProbe extra: cases Burp's rule reads as one stated type.
        let mut issue = mk_check(which, cx.e, detail);
        issue.confidence = "Certain".into();
        issue.ident = format!("{}{}", crate::scan::passive_merge::EXTRA_IDENT, which.id);
        v.push(issue);
    }
}

/// OpenAPI definition found (passive scan check), burp.Zge_.
fn openapi(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    let e = cx.e;
    let path = e
        .path
        .split_once("://")
        .and_then(|(_, r)| r.find('/').map(|i| r[i..].to_string()))
        .unwrap_or_else(|| e.path.clone());
    if webprobe_analysis::burp_checks::openapi_passive(&path, cx.resp) {
        v.push(mk_check(
            CH_OPENAPI_PASSIVE,
            e,
            "The response contains an OpenAPI definition.",
        ));
    }
}

/// Unencrypted communications (Burp KB): the response was served over plain
/// HTTP, so all of it is interceptable. Burp raises this once per host,
/// against the root path. An answer that only sends the browser on to HTTPS
/// is what a site should give here, and is no issue.
fn unencrypted(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    if !cx.e.https && !leads_to_https(cx) {
        let mut i = mk_check(
            CH_CLEARTEXT,
            cx.e,
            "The site communicates over plain HTTP; traffic can be read or modified in transit.",
        );
        i.path = "/".into();
        v.push(i);
    }
}

/// Whether the answer is a redirect to an `https:` address, by its status and
/// `Location` or by a `<meta http-equiv="refresh">` tag.
fn leads_to_https(cx: &PassiveCtx) -> bool {
    let secure = |url: &str| {
        url.trim()
            .get(..8)
            .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
    };
    if cx.p.status.starts_with('3')
        && util::get_header(&cx.p.headers, "Location").is_some_and(|l| secure(&l))
    {
        return true;
    }
    static REFRESH: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r#"\burl\s*=\s*["']?\s*https://"#).expect("a fixed pattern")
    });
    cx.html
        && cx.low.split("<meta").skip(1).any(|rest| {
            let tag = rest.split('>').next().unwrap_or("");
            tag.contains("http-equiv") && tag.contains("refresh") && REFRESH.is_match(tag)
        })
}

/// Frameable response (burp.Zm7y.ZL, issue burp.Zpe_: info / firm): a GET
/// answered with a non-redirect, sniffed-HTML page that carries at least
/// one URL-bearing element (burp.Zeyc) and no X-Frame-Options DENY or
/// SAMEORIGIN. A CSP frame-ancestors policy does not suppress it.
fn frameable(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    let get = cx
        .req
        .first
        .trim_start()
        .to_ascii_uppercase()
        .starts_with("GET ");
    let redirect = cx.p.status.starts_with('3');
    let xfo = util::get_header(&cx.p.headers, "X-Frame-Options").unwrap_or_default();
    let blocked =
        xfo.trim().eq_ignore_ascii_case("deny") || xfo.trim().eq_ignore_ascii_case("sameorigin");
    if get
        && !redirect
        && cx.html
        && !blocked
        && !burp_sniff_unknown(cx.resp, cx.p.head_len)
        && has_url_element(&cx.low)
    {
        v.push(mk_check(
            CH_FRAME,
            cx.e,
            "The response may be framed by another site (clickjacking risk).",
        ));
    }
}

/// HSTS only means anything over HTTPS.
fn hsts(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    if cx.ok_status && cx.e.https && !has_header(&cx.p.headers, "Strict-Transport-Security") {
        v.push(mk_check(CH_HSTS, cx.e, "No HSTS policy on an HTTPS response; downgrade and cookie-stripping attacks stay possible."));
    }
}

fn csp_missing(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    if cx.ok_status
        && cx.html
        && util::get_header(&cx.p.headers, "Content-Security-Policy")
            .unwrap_or_default()
            .is_empty()
    {
        v.push(mk_check(CH_CSP, cx.e, "No Content-Security-Policy, so injected scripts are not restricted by a content policy."));
    }
}

fn xcto(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    if cx.ok_status && cx.html && !has_header(&cx.p.headers, "X-Content-Type-Options") {
        v.push(mk_check(
            CH_XCTO,
            cx.e,
            "No nosniff directive; browsers may guess the content type.",
        ));
    }
}

fn referrer_policy(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    if cx.ok_status && cx.html && !has_header(&cx.p.headers, "Referrer-Policy") {
        v.push(mk_check(
            CH_REFERRER,
            cx.e,
            "No Referrer-Policy, so URLs (possibly with tokens) leak in the Referer header.",
        ));
    }
}

fn permissions_policy(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    if cx.ok_status
        && cx.html
        && !has_header(&cx.p.headers, "Permissions-Policy")
        && !has_header(&cx.p.headers, "Feature-Policy")
    {
        v.push(mk_check(CH_PERMISSIONS, cx.e, "No Permissions-Policy; powerful browser features are left enabled for embedded content."));
    }
}

fn server_version(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    if !(cx.ok_status && cx.html) {
        return;
    }
    if let Some(server) = util::get_header(&cx.p.headers, "Server") {
        let discloses =
            server.contains('/') || !server.split_whitespace().nth(1).unwrap_or("").is_empty();
        if discloses {
            v.push(mk_check(
                CH_SERVER,
                cx.e,
                format!("Server header: {server}"),
            ));
        }
    }
}

fn x_powered_by(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    if cx.ok_status
        && cx.html
        && let Some(xpb) = util::get_header(&cx.p.headers, "X-Powered-By")
    {
        v.push(mk_check(
            CH_XPB,
            cx.e,
            format!("X-Powered-By header: {xpb}"),
        ));
    }
}

fn aspnet_version(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    if !(cx.ok_status && cx.html) {
        return;
    }
    for h in ["X-AspNet-Version", "X-AspNetMvc-Version"] {
        if let Some(val) = util::get_header(&cx.p.headers, h) {
            v.push(mk_check(CH_ASPNET, cx.e, format!("{h} header: {val}")));
        }
    }
}

/// Cookies lacking SameSite (WebProbe-only; all Set-Cookie values). The
/// secure and HttpOnly units are Burp ports in `pack::cookie_flag`.
fn cookie_flags(cx: &PassiveCtx, v: &mut Vec<ScanIssue>, which: CheckDef) {
    if !cx.ok_status {
        return;
    }
    let e = cx.e;
    for (k, val) in &cx.p.headers {
        if !k.eq_ignore_ascii_case("Set-Cookie") {
            continue;
        }
        let c = parse_cookie(val);
        let secure = has_flag(&c.attrs, "secure");
        let hit = match which.id {
            "passive.cookie-samesite-missing" => attr_value(&c.attrs, "samesite").is_none(),
            _ => attr_value(&c.attrs, "samesite") == Some("none") && !secure,
        };
        if hit {
            v.push(mk_check(which, e, val.clone()));
        }
    }
}

/// What a cookie's name prefix requires that its Set-Cookie value lacks:
/// `__Secure-` needs Secure; `__Host-` needs Secure, `Path=/` and no
/// non-empty Domain. Empty when the name has no prefix or meets it.
pub fn prefix_violations(set_cookie: &str) -> Vec<&'static str> {
    let c = parse_cookie(set_cookie);
    let low = c.name.to_ascii_lowercase();
    let host = low.starts_with("__host-");
    if !host && !low.starts_with("__secure-") {
        return Vec::new();
    }
    let mut out = Vec::new();
    if !has_flag(&c.attrs, "secure") {
        out.push("the Secure attribute is missing");
    }
    if host {
        if attr_value(&c.attrs, "path") != Some("/") {
            out.push("the Path attribute is not /");
        }
        if attr_value(&c.attrs, "domain").is_some_and(|d| !d.trim().is_empty()) {
            out.push("a Domain attribute is set");
        }
    }
    out
}

/// Cookie prefix requirements not met (WebProbe extra), one issue per
/// cookie. A deletion counts too: the browser rejects it, so the cookie
/// it was meant to clear stays set.
fn cookie_prefix(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    for (k, val) in &cx.p.headers {
        if !k.eq_ignore_ascii_case("Set-Cookie") {
            continue;
        }
        let why = prefix_violations(val);
        if why.is_empty() {
            continue;
        }
        let name = parse_cookie(val).name.to_string();
        let mut i = mk_check(
            CH_COOKIE_PREFIX,
            cx.e,
            format!(
                "The cookie <b>{}</b> has a name prefix the browser enforces, but {}. Browsers reject the cookie, so it is never set (or never cleared).<br>Set-Cookie: {}",
                util::html_encode(&name),
                why.join(" and "),
                util::html_encode(val)
            ),
        );
        i.ident = format!("prefix: {name}");
        v.push(i);
    }
}

/// Why a session cookie's SameSite setting leaves it sent cross-site, if
/// it does. Deletions and CSRF tokens are not session cookies.
pub fn session_samesite_gap(set_cookie: &str) -> Option<&'static str> {
    let c = parse_cookie(set_cookie);
    let n = c.name.to_ascii_lowercase();
    let deleting = c.value.is_empty() || attr_value(&c.attrs, "max-age") == Some("0");
    if deleting
        || n.contains("csrf")
        || n.contains("xsrf")
        || !looks_session_cookie(c.name, c.value)
    {
        return None;
    }
    match attr_value(&c.attrs, "samesite").map(str::trim) {
        None => Some("has no SameSite attribute"),
        Some("strict" | "lax") => None,
        Some("none") if has_flag(&c.attrs, "secure") => None,
        Some("none") => Some("is SameSite=None without Secure, which browsers reject"),
        Some(_) => Some("has a SameSite value browsers do not recognise"),
    }
}

/// Session cookie without SameSite protection (WebProbe extra).
fn session_samesite(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    for (k, val) in &cx.p.headers {
        if !k.eq_ignore_ascii_case("Set-Cookie") {
            continue;
        }
        let Some(why) = session_samesite_gap(val) else {
            continue;
        };
        let name = parse_cookie(val).name.to_string();
        let mut i = mk_check(
            CH_SESSION_SAMESITE,
            cx.e,
            format!(
                "The session cookie <b>{}</b> {why}, so browsers can send it with cross-site requests (cross-site request forgery).<br>Set-Cookie: {}",
                util::html_encode(&name),
                util::html_encode(val)
            ),
        );
        i.ident = format!("samesite: {name}");
        v.push(i);
    }
}

/// CORS: compare the response against the Origin that was actually sent.
/// The five outcomes are exclusive; one unit per outcome.
fn cors(cx: &PassiveCtx, v: &mut Vec<ScanIssue>, which: CheckDef) {
    if !cx.ok_status {
        return;
    }
    let p = &cx.p;
    let acao = util::get_header(&p.headers, "Access-Control-Allow-Origin").unwrap_or_default();
    let acac = util::get_header(&p.headers, "Access-Control-Allow-Credentials")
        .map(|v| v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let found: Option<(CheckDef, String)> = if acao == "*" && acac {
        Some((CH_CORS_WILDCARD_CREDS, "Access-Control-Allow-Origin: * with credentials (browsers reject it, but the policy is broken).".into()))
    } else if acao == "*" {
        Some((
            CH_CORS_WILDCARD,
            "Access-Control-Allow-Origin: * lets any site read the response.".into(),
        ))
    } else if acao.eq_ignore_ascii_case("null") {
        Some((
            CH_CORS_NULL,
            "Access-Control-Allow-Origin: null trusts sandboxed/data: origins.".into(),
        ))
    } else if let Some(origin) = util::get_header(&cx.req.headers, "Origin") {
        if !acao.is_empty() && acao.eq_ignore_ascii_case(&origin) {
            if acac {
                Some((
                    CH_CORS_CREDS,
                    format!(
                        "Access-Control-Allow-Origin reflects {origin} and allows credentials."
                    ),
                ))
            } else {
                Some((
                    CH_CORS_REFLECT,
                    format!(
                        "Access-Control-Allow-Origin reflects the caller-supplied origin {origin}."
                    ),
                ))
            }
        } else {
            None
        }
    } else {
        None
    };
    if let Some((c, detail)) = found
        && c.id == which.id
    {
        v.push(mk_check(c, cx.e, detail));
    }
}

/// A redirect that hands a session cookie to a different host.
fn redirect_cookie(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    if !(cx.ok_status && cx.p.status.starts_with('3')) {
        return;
    }
    if let Some(loc) = util::get_header(&cx.p.headers, "Location") {
        let same_host = location_host(&loc)
            .map(|h| h == cx.e.host.to_ascii_lowercase())
            .unwrap_or(true);
        let session_cookie =
            cx.p.headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("Set-Cookie"))
                .any(|(_, val)| {
                    let c = parse_cookie(val);
                    looks_session_cookie(c.name, c.value)
                });
        if !same_host && session_cookie {
            v.push(mk_check(
                CH_REDIRECT_COOKIE,
                cx.e,
                format!(
                    "302 to {loc} sets a session cookie that is not scoped to the target host."
                ),
            ));
        }
    }
}

/// Cacheable HTTPS response (burp.Zma5, issue CACHEABLE_HTTPS_RESPONSE):
/// an HTTPS response with a 2xx status, stated as HTML, plain text, JSON,
/// XML, app or an unrecognised type (Burp MIME codes 256, 257, 260, 262,
/// 1025, 1) or sniffed as one of the first four, that no Cache-Control or
/// Pragma statement keeps out of caches. Burp collects those statements
/// from the headers and from `<meta http-equiv>` tags and tests them for
/// two Cache-Control values and one Pragma value; its strings are
/// encrypted in the jar. `no-store` is one (BurpSy's safe twin of
/// /px/cacheable sends only that) and Pragma's only caching value is
/// `no-cache`. `no-cache` and `private` both count here as the second
/// Cache-Control value, so the check can only report less than Burp,
/// never more.
fn cacheable_https(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    use webprobe_support::mime;
    let status = cx.p.status.parse::<u16>().unwrap_or(0);
    // WebProbe's binary gate holds for every passive check.
    if cx.binary || !cx.e.https || !(200..=299).contains(&status) {
        return;
    }
    let stated = mime::stated_code_all(
        cx.p.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("Content-Type"))
            .map(|(_, v)| v.as_str()),
    );
    let inferred = mime::inferred_code(stated, cx.body);
    let texty = [256, 257, 260, 262];
    if !(texty.contains(&stated) || stated == 1 || stated == 1025 || texty.contains(&inferred)) {
        return;
    }
    let mut cache_control = String::new();
    let mut pragma = String::new();
    for (k, val) in &cx.p.headers {
        if k.eq_ignore_ascii_case("Cache-Control") {
            cache_control.push_str(&val.to_ascii_lowercase());
        } else if k.eq_ignore_ascii_case("Pragma") {
            pragma.push_str(&val.to_ascii_lowercase());
        }
    }
    if cx.html {
        for tag in cx.low.split("<meta").skip(1).take(64) {
            let tag = tag.split('>').next().unwrap_or("");
            let content = tag.split("content=").nth(1).unwrap_or("");
            if tag.contains("http-equiv=\"cache-control\"")
                || tag.contains("http-equiv='cache-control'")
                || tag.contains("http-equiv=cache-control")
            {
                cache_control.push_str(content);
            } else if tag.contains("http-equiv=\"pragma\"")
                || tag.contains("http-equiv='pragma'")
                || tag.contains("http-equiv=pragma")
            {
                pragma.push_str(content);
            }
        }
    }
    let kept_out = ["no-store", "no-cache", "private"]
        .iter()
        .any(|d| cache_control.contains(d))
        || pragma.contains("no-cache");
    if !kept_out {
        v.push(mk_check(
            CH_CACHE,
            cx.e,
            "The HTTPS response has no Cache-Control or Pragma directive that keeps it out of browser and proxy caches.",
        ));
    }
}

/// Error / stack-trace signatures in the response body (WebProbe's own).
fn error_signatures(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    if cx.binary || !is_content(&cx.ct) {
        return;
    }
    for (kind, shown) in error_pages(&cx.text) {
        v.push(mk(
            kind.sev,
            kind.name,
            cx.e,
            format!("The response says: <b>{}</b>", util::html_encode(&shown)),
        ));
    }
}

/// Secrets in HTML comments (WebProbe's own).
fn comment_secrets(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    if cx.binary {
        return;
    }
    let text = &cx.text;
    let mut start = 0;
    while let Some(copen) = text[start..].find("<!--") {
        let cstart = start + copen + 4;
        let Some(cend) = text[cstart..].find("-->") else {
            break;
        };
        let comment = &text[cstart..cstart + cend];
        for (kw, name) in SECRET_KEYWORDS {
            if comment
                .to_ascii_lowercase()
                .contains(&kw.to_ascii_lowercase())
            {
                v.push(mk(
                    "info",
                    name,
                    cx.e,
                    comment.trim().chars().take(120).collect::<String>(),
                ));
            }
        }
        start = cstart + cend + 3;
    }
}

fn git_exposed(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    if cx.binary || !cx.ok_status {
        return;
    }
    let path = cx.e.path.to_ascii_lowercase();
    if (path.contains("/.git/") || path.ends_with("/.git"))
        && (cx.text.contains("[core]") || cx.text.contains("ref: refs/"))
    {
        v.push(mk_check(
            CH_GIT,
            cx.e,
            "Git metadata served by the web root (repository layout and history are exposed).",
        ));
    }
}

fn env_exposed(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    if cx.binary || !cx.ok_status {
        return;
    }
    let path = cx.e.path.to_ascii_lowercase();
    let env_path = path.ends_with("/.env") || path.contains("/.env?");
    let t = &cx.text;
    if env_path
        && (t.contains("APP_KEY=") || t.contains("DB_PASSWORD=") || t.contains("SECRET_KEY="))
    {
        v.push(mk_check(
            CH_ENV,
            cx.e,
            "Environment file served by the web root (secrets and credentials are exposed).",
        ));
    }
}

/// Metrics in the Prometheus text format, which name the routes, versions
/// and load of an application.
fn metrics_exposed(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    // A page about the format shows it as HTML.
    if cx.binary || !cx.ok_status || cx.html {
        return;
    }
    let typed = |line: &str| {
        line.strip_prefix("# TYPE ").is_some_and(|rest| {
            matches!(
                rest.split_whitespace().nth(1),
                Some("counter" | "gauge" | "histogram" | "summary")
            )
        })
    };
    if cx.text.lines().any(|l| l.starts_with("# HELP ")) && cx.text.lines().any(typed) {
        v.push(mk_check(
            CH_METRICS,
            cx.e,
            "The server gives its internal metrics, in the Prometheus format, to this request.",
        ));
    }
}

fn directory_listing(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    if cx.binary || !cx.ok_status {
        return;
    }
    let low = &cx.low;
    // Apache's column headings, which sort the index; they stay when the page
    // has a title and a heading of its own.
    let sorts = |column: &str| low.contains(&format!("href=\"?c={column};o="));
    // What the Windows `dir` command prints.
    let dir_command = low.contains("volume serial number is ") && low.contains("directory of ");
    if dir_command
        || cx.html
            && (low.contains("<title>index of")
            || low.contains("<h1>index of")
            || low.contains("directory listing for")
            // Express (serve-index), Jetty and IIS.
            || low.contains("<title>listing directory ")
            || low.contains("<title>directory: /")
            || low.contains("[to parent directory]")
            || (sorts("n") && sorts("m")))
    {
        v.push(mk_check(
            CH_DIR_LISTING,
            cx.e,
            "The server returns a directory index instead of refusing the request.",
        ));
    }
}

fn robots(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    if cx.binary || !cx.ok_status {
        return;
    }
    if cx.e.path.to_ascii_lowercase().ends_with("/robots.txt") {
        v.push(mk_check(
            CH_ROBOTS,
            cx.e,
            "robots.txt is reachable; its Disallow entries map the hidden parts of the site.",
        ));
    }
}

/// The text the information-disclosure checks search: the first
/// [`MAX_BYTE_SCAN`] bytes of the body, or only the headers when Burp's
/// sniffer finds the body unknown (burp.Zbz9). The three checks read it
/// once each and share it; it is not copied for them.
pub fn disclosure_text<'c>(cx: &'c PassiveCtx) -> Option<std::borrow::Cow<'c, str>> {
    if cx.binary || cx.text.is_empty() {
        return None;
    }
    if burp_sniff_unknown(cx.resp, cx.p.head_len) {
        let head = &cx.resp[..cx.p.head_len.min(cx.resp.len())];
        Some(String::from_utf8_lossy(head))
    } else {
        let text = cx
            .wide_text
            .get_or_init(|| String::from_utf8_lossy(cx.wide));
        Some(std::borrow::Cow::Borrowed(text.as_ref()))
    }
}

fn disclosure(cx: &PassiveCtx, v: &mut Vec<ScanIssue>, which: CheckDef) {
    let Some(text) = disclosure_text(cx) else {
        return;
    };
    let e = cx.e;
    match which.id {
        "passive.email-disclosed" => {
            if let Some(addr) = find_email_excluding(&text, &String::from_utf8_lossy(&e.req_raw)) {
                v.push(mk_check(
                    CH_EMAIL,
                    e,
                    format!("Address found in the response: {addr}"),
                ));
            }
        }
        "passive.private-ip-disclosed" => {
            if let Some(ip) = find_private_ip(&text) {
                v.push(mk_check(
                    CH_PRIVATE_IP,
                    e,
                    format!("Address found in the response: {ip}"),
                ));
            }
        }
        _ => {
            if let Some(card) = find_card(&text) {
                v.push(mk_check(
                    CH_CREDIT_CARD,
                    e,
                    format!("Luhn-valid number found in the response: {card}"),
                ));
            }
        }
    }
}

/// Mixed content: an HTTPS document pulling subresources over HTTP.
fn mixed_content(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    if !(cx.html && cx.e.https) {
        return;
    }
    let low = &cx.low;
    let mixed = ["script", "iframe", "img", "source", "video", "audio"]
        .iter()
        .flat_map(|t| tags(low, t))
        .find(|t| t.contains("http://"));
    let mixed_link = tags(low, "link")
        .into_iter()
        .find(|t| t.contains("stylesheet") && t.contains("http://"));
    if let Some(tag) = mixed.or(mixed_link) {
        v.push(mk_check(
            CH_MIXED,
            cx.e,
            format!("HTTPS page loads a subresource over HTTP: {}", tag.trim()),
        ));
    }
}

/// Login form posted in clear text.
fn cleartext_password(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    if !(cx.html && has_password_input(&cx.low)) {
        return;
    }
    let forms = tags(&cx.low, "form");
    let http_action = forms
        .iter()
        .find(|t| t.contains("action=\"http://") || t.contains("action='http://"));
    let relative_action = !cx.e.https
        && forms
            .iter()
            .any(|t| !t.contains("action=\"http") && !t.contains("action='http"));
    if let Some(tag) = http_action {
        v.push(mk_check(
            CH_LOGIN_HTTP,
            cx.e,
            format!("Password form submits over HTTP: {}", tag.trim()),
        ));
    } else if relative_action {
        v.push(mk_check(
            CH_LOGIN_HTTP,
            cx.e,
            "Password form on a plain-HTTP page submits its credentials unencrypted.",
        ));
    }
}

/// Password field with autocomplete enabled.
fn password_autocomplete(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    if !(cx.html && has_password_input(&cx.low)) {
        return;
    }
    let weak = tags(&cx.low, "input").into_iter().find(|t| {
        (t.contains("type=\"password\"") || t.contains("type='password'"))
            && !(t.contains("autocomplete=\"off\"")
                || t.contains("autocomplete='off'")
                || t.contains("autocomplete=\"new-password\"")
                || t.contains("autocomplete='new-password'"))
    });
    if let Some(tag) = weak {
        v.push(mk_check(CH_AUTOCOMPLETE, cx.e, tag.trim().to_string()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::csp;
    use crate::scan::retirejs;

    fn ex(path: &str, https: bool, headers: &str, body: &str) -> HistEntry {
        let resp = format!(
            "HTTP/1.1 200 OK\r\n{headers}Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        HistEntry {
            mime_memo: Default::default(),
            item_uuid: None,
            id: 1,
            ts: 0,
            method: "GET".into(),
            host: "example.com".into(),
            port: if https { 443 } else { 80 },
            https,
            path: path.into(),
            status: "200".into(),
            resp_len: resp.len(),
            req_raw: format!("GET {path} HTTP/1.1\r\nHost: example.com\r\n\r\n")
                .into_bytes()
                .into(),
            resp_raw: Some(resp.into_bytes().into()),
            note: None,
            highlight: None,
            audited: false,
            params: false,
            edited: false,
            orig_req: None,
            orig_resp: None,
            timing: None,
            extension: String::new(),
            title: String::new(),
            cookies: String::new(),
            listener_port: 0,
            ip: String::new(),
            diffs: None,
            source: Default::default(),
        }
    }

    const HTML: &str = "Content-Type: text/html; charset=utf-8\r\n";

    fn page(csp: &str) -> HistEntry {
        ex(
            "/",
            true,
            &format!("{HTML}Content-Security-Policy: {csp}\r\n"),
            "<html><body>hi</body></html>",
        )
    }

    #[test]
    fn a_plain_answer_that_leads_to_https_is_no_cleartext_issue() {
        let count = |status: &str, headers: &str, body: &str| {
            let mut e = ex("/", false, headers, body);
            let raw = String::from_utf8(e.resp_raw.as_ref().unwrap().to_vec()).unwrap();
            e.resp_raw = Some(raw.replacen("200 OK", status, 1).into_bytes().into());
            e.status = status[..3].into();
            only(&e, CH_CLEARTEXT).len()
        };
        let moved = "301 Moved Permanently";
        assert_eq!(count(moved, "Location: https://example.com/\r\n", ""), 0);
        assert_eq!(count(moved, "Location: HTTPS://example.com/\r\n", ""), 0);
        assert_eq!(count(moved, "Location: http://example.com/a\r\n", ""), 1);
        assert_eq!(count(moved, "Location: /login\r\n", ""), 1);
        // Not a redirect: the page itself was served in clear text.
        assert_eq!(
            count("200 OK", "Location: https://example.com/\r\n", "x"),
            1
        );
        let refresh = |url: &str| {
            format!(
                "<html><head><meta http-equiv=\"Refresh\" content=\"0; URL='{url}'\"></head></html>"
            )
        };
        assert_eq!(count("200 OK", HTML, &refresh("https://example.com/")), 0);
        assert_eq!(count("200 OK", HTML, &refresh("http://example.com/")), 1);
        let link = "<html><meta name=\"a\" content=\"b\"><a href=\"/?url=https://a\">x</a></html>";
        assert_eq!(count("200 OK", HTML, link), 1);
    }

    #[test]
    fn a_directory_listing_is_known_without_its_usual_title() {
        let apache = "<html><title>Our files</title><table><tr><th><a href=\"?C=N;O=D\">Name</a></th><th><a href=\"?C=M;O=A\">Last modified</a></th></tr></table></html>";
        assert_eq!(
            only(&ex("/f/", true, HTML, apache), CH_DIR_LISTING).len(),
            1
        );
        let dir = " Volume in drive C has no label.\r\n Volume Serial Number is 1A2B-3C4D\r\n\r\n Directory of C:\\inetpub\r\n";
        let text = "Content-Type: text/plain\r\n";
        assert_eq!(only(&ex("/d", true, text, dir), CH_DIR_LISTING).len(), 1);
        for page in [
            "<html><a href=\"?C=N;O=D\">Name</a></html>",
            "<html>The directory of our members</html>",
        ] {
            assert!(only(&ex("/p", true, HTML, page), CH_DIR_LISTING).is_empty());
        }
    }

    #[test]
    fn prometheus_metrics_are_reported_and_a_page_about_them_is_not() {
        let metrics = "# HELP process_cpu_seconds_total CPU time.\n# TYPE process_cpu_seconds_total counter\nprocess_cpu_seconds_total 4\n";
        let text = "Content-Type: text/plain; version=0.0.4\r\n";
        let found = only(&ex("/metrics", false, text, metrics), CH_METRICS);
        assert_eq!(found.len(), 1);
        let about = format!("<html><body><pre>\n{metrics}</pre></body></html>");
        assert!(only(&ex("/docs", false, HTML, &about), CH_METRICS).is_empty());
        let prose = "# HELP wanted\n# TYPE of thing\n";
        assert!(only(&ex("/notes", false, text, prose), CH_METRICS).is_empty());
    }

    /// The issues one check raises on its own.
    fn only(e: &HistEntry, c: CheckDef) -> Vec<ScanIssue> {
        run_passive(e, &|id| id == c.id)
    }

    const STRICT: &str = "default-src 'none'; script-src 'nonce-abcdefghijklmnopqrstuv'; style-src 'self'; frame-ancestors 'none'; form-action 'self'";

    /// Not a test of behaviour: prints what each passive check costs on a
    /// large HTML page and on three bodies of 2 MB (#2053), slowest first.
    /// Run with
    /// `cargo test --release -p webprobe-passive-checks --lib passive_check_cost -- --ignored --nocapture`.
    #[test]
    #[ignore = "a timing report, run by hand"]
    fn passive_check_cost_on_large_bodies() {
        const HTML: &str = "text/html; charset=utf-8";
        let row = "<div class=row><a href=\"/x?id=1\">row</a> lorem ipsum dolor sit amet</div>\n";
        let page = |rows: usize| format!("<html><body>{}</body></html>", row.repeat(rows));
        cost("page of 230 KB", HTML, &page(3000));
        cost("page of 2 MB", HTML, &page(2 * 1024 * 1024 / row.len()));
        // An export: every record has a number, an address and a card of its own.
        let mut export = String::from("[");
        let mut n = 0u32;
        while export.len() < 2 * 1024 * 1024 {
            n += 1;
            export.push_str(&format!(
                "{{\"id\":{n},\"name\":\"user {n}\",\"email\":\"user{n}@example.com\",\"ssn\":\"{:03}-{:02}-{:04}\",\"ip\":\"10.{}.{}.7\",\"card\":\"4111 1111 1111 {:04}\"}},\n",
                1 + n % 600,
                1 + n % 90,
                1 + n % 9000,
                n % 250,
                n / 250 % 250,
                n % 10000
            ));
        }
        export.push_str("{}]");
        cost("JSON export of 2 MB", "application/json", &export);
        let strings: String = (0..2 * 1024 * 1024 / 20)
            .map(|n| format!("server=h{n};uid=a\"\n"))
            .collect();
        cost("connection strings, 2 MB", "text/plain", &strings);
        let line = "2026-12-25 12:00:00 INFO request 4711 from 203.0.113.5 took 12 ms, 200 OK\n";
        cost(
            "log of 2 MB",
            "text/plain",
            &line.repeat(2 * 1024 * 1024 / line.len()),
        );
    }

    fn cost(what: &str, content_type: &str, body: &str) {
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let e = HistEntry {
            method: "GET".into(),
            host: "bench.example".into(),
            port: 80,
            path: "/big".into(),
            status: "200".into(),
            req_raw: b"GET /big HTTP/1.1\r\nHost: bench.example\r\n\r\n"
                .to_vec()
                .into(),
            resp_raw: Some(resp.into_bytes().into()),
            ..Default::default()
        };
        let state = webprobe_scan_state::passive_state::PassiveState::default();
        let all = |_: &str| true;
        const RUNS: u32 = 10;
        let second = std::time::Duration::from_secs(1);
        // Warm the lazily built tables so they are not charged to a check.
        let issues = run_passive_budgeted(&e, &all, Some(&state), second).len();
        // The whole audit of one response, as a scan or the proxy runs it.
        let t = std::time::Instant::now();
        for _ in 0..RUNS {
            std::hint::black_box(run_passive_budgeted(&e, &all, Some(&state), second));
        }
        let whole = t.elapsed() / RUNS;
        let t = std::time::Instant::now();
        for _ in 0..RUNS {
            let resp = e.resp_raw.as_ref().unwrap();
            std::hint::black_box(PassiveCtx::new(&e, resp, Some(&state), &all));
        }
        let ctx_cost = t.elapsed() / RUNS;
        let resp = e.resp_raw.as_ref().unwrap();
        let cx = PassiveCtx::new(&e, resp, Some(&state), &all);
        let mut rows: Vec<(std::time::Duration, &str)> = PASSIVE_CHECKS
            .iter()
            .map(|c| {
                let t = std::time::Instant::now();
                for _ in 0..RUNS {
                    let mut v = Vec::new();
                    (c.run)(&cx, &mut v);
                    std::hint::black_box(v);
                }
                (t.elapsed() / RUNS, c.id())
            })
            .collect();
        rows.sort_by_key(|r| std::cmp::Reverse(r.0));
        let total: std::time::Duration = rows.iter().map(|r| r.0).sum();
        println!(
            "{what} ({} bytes): whole audit {whole:?}, {issues} issues; context {ctx_cost:?}; {} checks one by one {total:?}",
            body.len(),
            rows.len()
        );
        for (d, id) in rows.iter().take(8) {
            println!("{d:>12?}  {id}");
        }
    }

    /// #2053: what the byte-level checks look for is found after the first
    /// 256 KB of a body and up to 2 MB, and not after that. The checks that
    /// copy the text still stop at 256 KB.
    #[test]
    fn the_byte_level_checks_read_2_mb_and_the_text_checks_256_kb() {
        let key = pem("RSA PRIVATE KEY", 4);
        let errors = PASSIVE_CHECKS.iter().map(|c| c.def);
        let errors = { errors }
            .find(|c| c.id == "passive.error-signatures")
            .unwrap();
        let finds: [(CheckDef, &str); 9] = [
            (CH_PRIVATE_KEY, &key),
            (
                pack::CH_DB_CONNECTION,
                "<pre>Server=db01;Database=shop;User Id=sa;Password=hunter2;</pre>",
            ),
            (
                pack::CH_DB_CONNECTION_URI,
                "db: mysql://user:password@db.internal:3306/shop ",
            ),
            (pack::CH_SOURCE_CODE, "<p>x</p><?php echo $secret; ?>"),
            (CH_SSN, "<p>SSN: 123-45-6789 </p>"),
            (CH_CREDIT_CARD, "<p>card 4111 1111 1111 1111 </p>"),
            (CH_EMAIL, "<p>write to admin@example.com </p>"),
            (CH_PRIVATE_IP, "<p>host 10.1.2.3 </p>"),
            // A check that copies the text: found only near the start.
            (errors, "<p>You have an error in your SQL syntax</p>"),
        ];
        let filler = "<p>lorem ipsum dolor sit amet</p>\n";
        let after = |bytes: usize, find: &str| {
            let mut body = filler.repeat(bytes / filler.len() + 1);
            body.push_str(find);
            body.push_str(filler);
            ex("/long", true, HTML, &body)
        };
        for (check, find) in finds {
            let found = |bytes: usize| !only(&after(bytes, find), check).is_empty();
            let copies_text = check.id == errors.id;
            assert!(found(1000), "{}: at the start", check.id);
            assert_eq!(
                found(MAX_BODY_SCAN + 1000),
                !copies_text,
                "{}: after 256 KB",
                check.id
            );
            assert_eq!(
                found(MAX_BYTE_SCAN - 4000),
                !copies_text,
                "{}: before 2 MB",
                check.id
            );
            assert!(!found(MAX_BYTE_SCAN + 1000), "{}: after 2 MB", check.id);
        }
        // Cut in the middle of what is looked for: not found, and no panic.
        let mut cut = filler.repeat((MAX_BYTE_SCAN - 10) / filler.len());
        cut.push_str(&" ".repeat(MAX_BYTE_SCAN - 6 - cut.len()));
        cut.push_str("123-45-6789 and é 10.1.2.3 ");
        assert!(run_passive(&ex("/cut", true, HTML, &cut), &|_| true).len() < 20);
    }

    /// #2053: an export has a number in every record. The first hundred are
    /// reported, each once, and the last of them says that there are more.
    #[test]
    fn a_response_reports_at_most_a_hundred_social_security_numbers() {
        let numbers = |count: usize| -> String {
            (0..count)
                .map(|n| {
                    let (area, group, serial) = (100 + n % 500, 1 + n / 500 % 99, 1 + n / 49_500);
                    format!("{{\"ssn\":\"{area:03}-{group:02}-{serial:04}\"}},\n")
                })
                .collect()
        };
        let report = |body: &str| only(&ex("/export", true, HTML, body), CH_SSN);
        let said_more = |i: &ScanIssue| i.detail.contains("more social security numbers");

        let v = report(&numbers(MAX_SSNS));
        assert_eq!(v.len(), MAX_SSNS);
        assert!(!v.iter().any(said_more), "exactly a hundred is all of them");

        // A repeated number is no other number.
        let v = report(&(numbers(MAX_SSNS) + &numbers(MAX_SSNS)));
        assert_eq!(v.len(), MAX_SSNS);
        assert!(!v.iter().any(said_more));

        let v = report(&numbers(MAX_SSNS + 1));
        assert_eq!(v.len(), MAX_SSNS);
        assert_eq!(v[0].ident, "100-01-0001");
        assert_eq!(v[MAX_SSNS - 1].ident, "199-01-0001");
        assert!(said_more(&v[MAX_SSNS - 1]) && !v[..MAX_SSNS - 1].iter().any(said_more));
        let idents: std::collections::HashSet<&str> = v.iter().map(|i| i.ident.as_str()).collect();
        assert_eq!(idents.len(), MAX_SSNS);

        // As many as 2 MB hold: still a hundred, and soon.
        let many = numbers(MAX_BYTE_SCAN / 22);
        assert!(many.len() > MAX_BYTE_SCAN - 100);
        assert_eq!(report(&many).len(), MAX_SSNS);
        let (all, more) = find_ssns(many.as_bytes(), usize::MAX);
        assert!(all.len() > 90_000 && !more, "{}", all.len());
    }

    /// #2053: a body can be made of connection strings. The first hundred
    /// different ones are reported, the last says that there are more, and
    /// what the others reveal still sets the severity.
    #[test]
    fn a_response_reports_at_most_a_hundred_database_connection_strings() {
        let strings = |count: usize| -> String {
            (0..count)
                .map(|n| format!("server=h{n};uid=a\"\n"))
                .collect()
        };
        let report = |body: &str| only(&ex("/dump", true, HTML, body), pack::CH_DB_CONNECTION);
        let said_more = |i: &ScanIssue| i.detail.contains("more database connection strings");
        let most = pack::MAX_DB_STRINGS;

        let v = report(&(strings(most) + &strings(most)));
        assert_eq!(v.len(), most);
        assert!(
            !v.iter().any(said_more),
            "a repeated string is no other one"
        );

        let mut body = strings(most + 1);
        body.push_str("server=last;pwd=hunter2\"");
        let v = report(&body);
        assert_eq!(v.len(), most);
        assert_eq!(
            (v[0].ident.as_str(), v[most - 1].ident.as_str()),
            ("server=h0;uid=a", "server=h99;uid=a")
        );
        assert!(said_more(&v[most - 1]) && !v[..most - 1].iter().any(said_more));
        // The password is in a string that is not reported one by one.
        assert!(
            v.iter()
                .all(|i| i.sev == "medium" && i.detail.contains("<li>Password</li>"))
        );

        // As many as 2 MB hold, in well under the time the list took.
        let many = strings(MAX_BYTE_SCAN / 20);
        assert!(many.len() > MAX_BYTE_SCAN - MAX_BYTE_SCAN / 8);
        let began = std::time::Instant::now();
        assert_eq!(report(&many).len(), most);
        let (all, _, more) = pack::db_strings(many.as_bytes(), usize::MAX);
        assert!(all.len() > 90_000 && !more, "{}", all.len());
        assert!(began.elapsed() < std::time::Duration::from_secs(20));
    }

    /// An error signature is found whatever its case, in a body that is
    /// not valid UTF-8 too, and every signature is ASCII (the search of the
    /// lowercased text relies on that).
    #[test]
    fn error_signatures_match_any_case_in_any_text_body() {
        let mut body =
            b"<p>caf\xe9 \xff\xfe you have an error in your sql SYNTAX near</p>".to_vec();
        body.extend_from_slice(b"<pre>TRACEBACK (MOST RECENT CALL LAST)</pre>");
        let mut resp = format!(
            "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        resp.extend_from_slice(&body);
        let e = HistEntry {
            method: "GET".into(),
            host: "x.test".into(),
            port: 80,
            path: "/".into(),
            status: "500".into(),
            req_raw: b"GET / HTTP/1.1\r\nHost: x.test\r\n\r\n".to_vec().into(),
            resp_raw: Some(resp.into()),
            ..Default::default()
        };
        let names: Vec<String> = run_passive(&e, &|id| id == "passive.error-signatures")
            .into_iter()
            .map(|i| i.name)
            .collect();
        assert_eq!(
            names,
            [
                "SQL error message in response",
                "Python stack trace disclosed in response"
            ]
        );
    }

    #[test]
    fn strict_policy_raises_no_csp_issue() {
        let e = page(STRICT);
        let names: Vec<String> = run_passive(&e, &|id| {
            id.starts_with("passive.csp-") && id != "passive.csp-missing"
        })
        .into_iter()
        .map(|i| i.name)
        .collect();
        assert!(names.is_empty(), "{names:?}");
    }

    #[test]
    fn csp_not_enforced() {
        let e = ex(
            "/",
            true,
            &format!("{HTML}Content-Security-Policy-Report-Only: {STRICT}\r\n"),
            "<html></html>",
        );
        let v = only(&e, csp::CSP_NOT_ENFORCED);
        assert_eq!(v.len(), 1);
        assert!(
            v[0].detail
                .contains("Content-Security-Policy-Report-Only header"),
            "{}",
            v[0].detail
        );
        assert!(only(&page(STRICT), csp::CSP_NOT_ENFORCED).is_empty());
        // No policy at all: "header not set" covers it, not this issue.
        assert!(only(&ex("/", true, HTML, "<html></html>"), csp::CSP_NOT_ENFORCED).is_empty());
    }

    #[test]
    fn csp_untrusted_scripts() {
        let v = only(
            &page(
                "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; frame-ancestors 'none'",
            ),
            csp::CSP_UNTRUSTED_SCRIPTS,
        );
        assert_eq!(v.len(), 1);
        assert!(
            v[0].detail
                .contains("unsafe-inline which can allow arbitrary scripts")
                && v[0].detail.contains("unsafe-eval"),
            "{}",
            v[0].detail
        );
        let v = only(&page("script-src 'nonce-abc'"), csp::CSP_UNTRUSTED_SCRIPTS);
        assert!(
            v[0].detail.contains("nonce is under 8 characters"),
            "{}",
            v[0].detail
        );
        assert!(only(&page(STRICT), csp::CSP_UNTRUSTED_SCRIPTS).is_empty());
    }

    #[test]
    fn csp_untrusted_styles() {
        let v = only(
            &page("default-src 'self'; style-src 'unsafe-inline'"),
            csp::CSP_UNTRUSTED_STYLES,
        );
        assert_eq!(v.len(), 1);
        assert!(v[0].detail.contains("arbitrary styles"), "{}", v[0].detail);
        assert!(only(&page(STRICT), csp::CSP_UNTRUSTED_STYLES).is_empty());
    }

    #[test]
    fn csp_allowlisted_scripts() {
        assert_eq!(
            only(
                &page("default-src 'self'; script-src https://cdn.example.net"),
                csp::CSP_ALLOWLISTED_SCRIPTS
            )
            .len(),
            1
        );
        assert!(only(&page(STRICT), csp::CSP_ALLOWLISTED_SCRIPTS).is_empty());
        // A global wildcard is the untrusted-scripts issue, not this one.
        assert!(only(&page("script-src *"), csp::CSP_ALLOWLISTED_SCRIPTS).is_empty());
    }

    #[test]
    fn csp_clickjacking() {
        let v = only(&page("default-src 'self'"), csp::CSP_CLICKJACKING);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].confidence, "Certain");
        assert!(
            v[0].detail
                .contains("frame-ancestors directive is not present"),
            "{}",
            v[0].detail
        );
        assert!(only(&page(STRICT), csp::CSP_CLICKJACKING).is_empty());
        // X-Frame-Options covers framing.
        let e = ex(
            "/",
            true,
            &format!(
                "{HTML}X-Frame-Options: DENY\r\nContent-Security-Policy: default-src 'self'\r\n"
            ),
            "<html></html>",
        );
        assert!(only(&e, csp::CSP_CLICKJACKING).is_empty());
    }

    #[test]
    fn csp_form_hijacking() {
        assert_eq!(
            only(
                &page("script-src 'self'; frame-ancestors 'none'"),
                csp::CSP_FORM_HIJACKING
            )
            .len(),
            1
        );
        // Burp lets default-src stand in for form-action (Zupz.Zw); WebProbe
        // reports it as an extra, hidden unless extra checks are on.
        let fallback = only(&page("default-src 'self'"), csp::CSP_FORM_HIJACKING);
        assert_eq!(fallback.len(), 1);
        assert!(!crate::scan::passive_merge::burp_visible(&fallback[0]));
        assert_eq!(
            only(&page("form-action *"), csp::CSP_FORM_HIJACKING).len(),
            1
        );
        assert!(only(&page(STRICT), csp::CSP_FORM_HIJACKING).is_empty());
    }

    #[test]
    fn csp_malformed() {
        let v = only(
            &page("default-src 'self'; bogus-directive x"),
            csp::CSP_MALFORMED,
        );
        assert_eq!(v.len(), 1);
        assert!(v[0].detail.contains("bogus-directive"), "{}", v[0].detail);
        assert!(only(&page(STRICT), csp::CSP_MALFORMED).is_empty());
    }

    #[test]
    fn password_submitted_using_get() {
        let body = "<html><form action=\"/login\"><input type=\"text\" name=\"user\"><input type=\"password\" name=\"pw\"></form></html>";
        let v = only(&ex("/account/", false, HTML, body), CH_PASSWORD_GET);
        assert_eq!(v.len(), 1);
        assert_eq!(
            v[0].detail,
            "The page contains a form with the following action URL, which is submitted using the GET method:<ul><li>http://example.com/login</li></ul>The form contains the following password field:<ul><li>pw</li></ul>"
        );
        let post = body.replace("<form ", "<form method=\"POST\" ");
        assert!(only(&ex("/account/", false, HTML, &post), CH_PASSWORD_GET).is_empty());
        // A password input without a name is not submitted.
        let unnamed = "<form method=get action=x><input type=password></form>";
        assert!(only(&ex("/", false, HTML, unnamed), CH_PASSWORD_GET).is_empty());
        assert_eq!(resolve("https://h/a/b?q", "c"), "https://h/a/c");
        assert_eq!(resolve("https://h/a/b", "//o/x"), "https://o/x");
    }

    fn pem(kind: &str, lines: usize) -> String {
        let line = "MIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu\n";
        format!(
            "<pre>-----BEGIN {kind}-----\n{}-----END {kind}-----</pre>",
            line.repeat(lines)
        )
    }

    #[test]
    fn private_key_disclosed() {
        let v = only(
            &ex("/k", true, HTML, &pem("RSA PRIVATE KEY", 4)),
            CH_PRIVATE_KEY,
        );
        assert_eq!(v.len(), 1);
        assert_eq!(
            v[0].detail,
            "The response appears to contain a cryptographic private key."
        );
        assert_eq!(
            (v[0].sev.as_str(), v[0].confidence.as_str()),
            ("info", "Certain")
        );
        // Under 200 base64 characters, or not a private key.
        assert!(
            only(
                &ex("/k", true, HTML, &pem("RSA PRIVATE KEY", 2)),
                CH_PRIVATE_KEY
            )
            .is_empty()
        );
        assert!(only(&ex("/k", true, HTML, &pem("PUBLIC KEY", 4)), CH_PRIVATE_KEY).is_empty());
    }

    #[test]
    fn social_security_numbers_disclosed() {
        // One issue per number (Zcuc.Zm keys on it), repeats folded.
        let v = only(
            &ex(
                "/u",
                true,
                HTML,
                "<p>SSN: 123-45-6789, again 123-45-6789; spouse 234 56 7890.</p>",
            ),
            CH_SSN,
        );
        assert_eq!(
            v.iter().map(|i| i.ident.as_str()).collect::<Vec<_>>(),
            ["123-45-6789", "234 56 7890"]
        );
        assert_eq!(
            v[0].detail,
            "The following social security number was disclosed in the response:<ul><li>123-45-6789</li></ul>"
        );
        for neg in [
            "078-05-1120",
            "666-12-3456",
            "900-12-3456",
            "123-00-4567",
            "123-45 6789",
            "x123-45-6789",
            "123-45-67890",
            "99-123-45-6789",
            "123-45-6789-12",
        ] {
            assert!(
                only(&ex("/u", true, HTML, &format!("<p>{neg} </p>")), CH_SSN).is_empty(),
                "{neg}"
            );
        }
    }

    /// The merge key: name, host, path (not for origin-scoped types) and
    /// the pervasive identifier.
    #[test]
    fn merge_key_keeps_values_apart_and_scopes_by_origin() {
        let shared = crate::net::Shared::new();
        let a = only(
            &ex("/a", true, HTML, "<p>123-45-6789 and 234-56-7890 </p>"),
            CH_SSN,
        );
        let b = only(&ex("/b", true, HTML, "<p>123-45-6789 </p>"), CH_SSN);
        crate::scan::add_passive_issues(&shared, a);
        crate::scan::add_passive_issues(&shared, b);
        assert_eq!(
            shared.issues.lock().len(),
            2,
            "two numbers; the second path repeats one (SSNs key by origin)"
        );
        let mut c = only(
            &ex(
                "/a",
                true,
                &format!("{HTML}Set-Cookie: k=1\r\nSet-Cookie: k=2\r\n"),
                "x",
            ),
            pack::CH_DUPLICATE_COOKIES,
        );
        c.extend(only(
            &ex(
                "/b",
                true,
                &format!("{HTML}Set-Cookie: k=1\r\nSet-Cookie: k=2\r\n"),
                "x",
            ),
            pack::CH_DUPLICATE_COOKIES,
        ));
        crate::scan::add_passive_issues(&shared, c);
        assert_eq!(
            shared
                .issues
                .lock()
                .iter()
                .filter(|i| i.name == "Duplicate cookies set")
                .count(),
            2,
            "path-scoped"
        );
        assert_eq!(
            crate::scan::passive_merge_key(&shared.issues.lock()[0]),
            "Social security numbers disclosed|example.com||123-45-6789"
        );
    }

    const REPO: &str = r#"{
      "wpfixture": {
        "vulnerabilities": [
          {"below": "1.4.0", "identifiers": {"summary": "XSS in render", "CVE": ["CVE-2099-0001"]}, "info": ["https://example.invalid/a"]},
          {"atOrAbove": "1.2.0", "below": "1.3.5", "identifiers": {"summary": "Prototype pollution"}, "info": ["https://example.invalid/pp", "https://example.invalid/dead"]}
        ],
        "extractors": {
          "func": ["wpfixture.version"],
          "uri": ["/wpfixture/(§§version§§)/wpfixture(\\.min)?\\.js"],
          "filename": ["wpfixture-(§§version§§)(\\.min)?\\.js"],
          "filecontent": ["/\\*! wpfixture v(§§version§§)", "(?<=x)wpfixture"]
        }
      },
      "safelib": {"vulnerabilities": [], "extractors": {"filename": ["safelib-(§§version§§)\\.js"]}}
    }"#;

    fn repo() -> retirejs::Repository {
        retirejs::Repository::parse(
            REPO,
            ["https://example.invalid/dead".to_string()]
                .into_iter()
                .collect(),
        )
        .unwrap()
    }

    fn vuln_js(e: &HistEntry) -> Vec<ScanIssue> {
        retire_with(&repo(), e)
    }

    fn retire_with(r: &retirejs::Repository, e: &HistEntry) -> Vec<ScanIssue> {
        let resp = e.resp_raw.clone().unwrap();
        let cx = PassiveCtx::new(e, &resp, None, &|_| true);
        let mut v = Vec::new();
        retirejs::run_with(r, &cx, &mut v);
        v
    }

    const JS: &str = "Content-Type: application/javascript\r\n";

    #[test]
    fn vulnerable_js_dependency_by_url_content_and_script_tag() {
        let r = repo();
        assert_eq!(
            r.skipped.len(),
            1,
            "the look-behind extractor is reported, not guessed"
        );
        // URL extractor: 1.2.3 has both vulnerabilities.
        let v = vuln_js(&ex(
            "/static/wpfixture/1.2.3/wpfixture.min.js",
            true,
            JS,
            "x",
        ));
        assert_eq!(v.len(), 1);
        let d = &v[0].detail;
        assert!(d.starts_with("<p>We observed a vulnerable JavaScript library.</p>\n<p>We detected <strong>wpfixture</strong> version <strong>1.2.3</strong>, which has the following vulnerabilities:</p>\n<ul>\n<li>\n<a href='https://nvd.nist.gov/vuln/detail/CVE-2099-0001'>CVE-2099-0001</a>: XSS in render<br/>\n</li>\n"), "{d}");
        assert!(d.contains("<li>\nPrototype pollution<br/>\n<a href='https://example.invalid/pp'>https://example.invalid/pp</a><br/>\n</li>\n</ul><br/>\n"), "{d}");
        assert_eq!(
            (v[0].sev.as_str(), v[0].confidence.as_str()),
            ("low", "Tentative")
        );
        // Content extractor when the URL says nothing: 1.3.9 has only the
        // first one.
        let v = vuln_js(&ex(
            "/app/bundle.js",
            true,
            JS,
            "/*! wpfixture v1.3.9 */ var a;",
        ));
        assert_eq!(v.len(), 1);
        assert!(
            v[0].detail
                .contains("version <strong>1.3.9</strong>, which has the following vulnerability:"),
            "{}",
            v[0].detail
        );
        // HTML page: the script tags' src.
        let v = vuln_js(&ex(
            "/",
            true,
            HTML,
            "<html><script src=\"/js/wpfixture-1.0.0.js\"></script><script src='/js/safelib-0.1.js'></script></html>",
        ));
        assert_eq!(v.len(), 1);
        assert!(v[0].detail.contains("<strong>1.0.0</strong>"));
    }

    #[test]
    fn vulnerable_js_dependency_negative() {
        // Fixed version, a library without vulnerabilities, no scripts.
        assert!(vuln_js(&ex("/static/wpfixture/1.4.0/wpfixture.js", true, JS, "x")).is_empty());
        assert!(vuln_js(&ex("/app/bundle.js", true, JS, "/*! wpfixture v2.0.0 */")).is_empty());
        assert!(
            vuln_js(&ex(
                "/",
                true,
                HTML,
                "<script src=/js/safelib-0.1.js></script><script>var x</script>"
            ))
            .is_empty()
        );
        // A library without extractors makes the repository invalid.
        assert!(
            retirejs::Repository::parse(
                r#"{"x": {"vulnerabilities": [{"below": "1"}]}}"#,
                Default::default()
            )
            .is_err()
        );
    }

    /// Each new check stops when the scan configuration switches it off.
    #[test]
    fn switching_a_check_off_stops_it() {
        crate::register();
        retirejs::set_repository(repo());
        let shared = crate::net::Shared::new();
        let cases: Vec<(CheckDef, HistEntry)> = vec![
            (
                csp::CSP_NOT_ENFORCED,
                ex(
                    "/",
                    true,
                    &format!("{HTML}Content-Security-Policy-Report-Only: {STRICT}\r\n"),
                    "<html></html>",
                ),
            ),
            (
                csp::CSP_UNTRUSTED_SCRIPTS,
                page("script-src 'unsafe-inline'"),
            ),
            (csp::CSP_UNTRUSTED_STYLES, page("style-src 'unsafe-inline'")),
            (
                csp::CSP_ALLOWLISTED_SCRIPTS,
                page("script-src https://cdn.example.net"),
            ),
            (csp::CSP_CLICKJACKING, page("default-src 'self'")),
            (csp::CSP_FORM_HIJACKING, page("script-src 'self'")),
            (
                csp::CSP_MALFORMED,
                page("default-src 'self'; bogus-directive x"),
            ),
            (
                CH_PASSWORD_GET,
                ex(
                    "/",
                    false,
                    HTML,
                    "<form><input type=password name=p></form>",
                ),
            ),
            (CH_PRIVATE_KEY, ex("/k", true, HTML, &pem("PRIVATE KEY", 4))),
            (CH_SSN, ex("/u", true, HTML, "ssn 123-45-6789 ")),
            (
                retirejs::CH_VULNERABLE_JS,
                ex("/static/wpfixture/1.2.3/wpfixture.js", true, JS, "x"),
            ),
        ];
        for (c, e) in cases {
            *crate::scan_config::shared_config(&shared).lock() = Default::default();
            assert!(
                crate::scan::passive_check_for(&shared, &e)
                    .iter()
                    .any(|i| i.name == c.name),
                "{} on",
                c.id
            );
            crate::scan_config::shared_config(&shared)
                .lock()
                .disabled_checks
                .insert(c.id.to_string());
            assert!(
                !crate::scan::passive_check_for(&shared, &e)
                    .iter()
                    .any(|i| i.name == c.name),
                "{} off",
                c.id
            );
        }
        assert_eq!(
            crate::scan::check_note(retirejs::CH_VULNERABLE_JS.id)
                .as_deref()
                .map(|n| n.contains("skipped")),
            Some(true)
        );
    }

    /// The real repository (`WEBPROBE_RETIREJS`), when given, loads; its
    /// unsupported extractors are listed rather than guessed at.
    #[test]
    fn real_repository_loads_when_given() {
        let Ok(path) = std::env::var("WEBPROBE_RETIREJS") else {
            return;
        };
        let r = retirejs::Repository::load(std::path::Path::new(&path)).unwrap();
        eprintln!("{} libraries, skipped: {:?}", r.libs_len(), r.skipped);
        assert!(r.libs_len() > 10);
        assert!(
            r.skipped.is_empty(),
            "jquery's back-reference and lodash's look-behind are rewritten: {:?}",
            r.skipped
        );
        // The roadmap's acceptance row: an old jQuery, by URL and by content.
        let by_url = retire_with(&r, &ex("/js/jquery-1.8.1.min.js", true, JS, "x"));
        assert_eq!(by_url.len(), 1);
        assert!(
            by_url[0].detail.contains("version <strong>1.8.1"),
            "{}",
            by_url[0].detail
        );
        let body = "/*! jQuery v1.8.1 jquery.com | jquery.org/license */ var x;";
        assert_eq!(retire_with(&r, &ex("/app.js", true, JS, body)).len(), 1);
        assert!(retire_with(&r, &ex("/js/jquery-3.7.1.min.js", true, JS, "x")).is_empty());
    }

    #[test]
    fn cookie_flags_one_issue_per_cookie() {
        let h = format!(
            "{HTML}Set-Cookie: sessionid=abcdef; Path=/\r\nSet-Cookie: theme=darkmode\r\nSet-Cookie: x=ab\r\n"
        );
        let sec = only(&ex("/", true, &h, "x"), CH_COOKIE_SECURE);
        assert_eq!(
            names(&sec),
            [
                (
                    "TLS cookie without secure flag set".to_string(),
                    "Session: sessionid".to_string()
                ),
                (
                    "TLS cookie without secure flag set".to_string(),
                    "Other: theme".to_string()
                )
            ]
        );
        assert_eq!(
            (
                sec[0].sev.as_str(),
                sec[0].confidence.as_str(),
                sec[1].sev.as_str(),
                sec[1].confidence.as_str()
            ),
            ("medium", "Firm", "info", "Certain")
        );
        assert_eq!(
            sec[1].detail,
            "The following cookie was issued by the application and does not have the secure flag set:<ul><li>theme</li></ul>The cookie does not appear to contain a session token, which may reduce the risk associated with this issue. You should review the contents of the cookie to determine its function."
        );
        let ho = only(&ex("/", true, &h, "x"), CH_COOKIE_HTTPONLY);
        assert_eq!(
            (ho.len(), ho[0].sev.as_str(), ho[0].confidence.as_str()),
            (2, "low", "Firm")
        );
        assert!(
            only(&ex("/", false, &h, "x"), CH_COOKIE_SECURE).is_empty(),
            "plain HTTP"
        );
        // Two cookies on one path stay two issues after merging.
        let shared = crate::net::Shared::new();
        crate::scan::add_passive_issues(&shared, ho);
        assert_eq!(shared.issues.lock().len(), 2);
    }

    #[test]
    fn pervasive_issue_merges_at_the_tenth_location() {
        assert_eq!(crate::scan::common_path("/a/b/c", "/a/b/d"), "/a/b");
        assert_eq!(crate::scan::common_path("/a/b", "/a/b/c"), "/a/b");
        assert_eq!(crate::scan::common_path("/x", "/y"), "/");
        assert_eq!(crate::scan::common_path("/", "/a"), "/");
        let shared = crate::net::Shared::new();
        let dup = format!("{HTML}Set-Cookie: k=1\r\nSet-Cookie: k=2\r\n");
        for n in 0..9 {
            crate::scan::add_passive_issues(
                &shared,
                only(
                    &ex(&format!("/shop/item{n}"), true, &dup, "x"),
                    pack::CH_DUPLICATE_COOKIES,
                ),
            );
        }
        assert_eq!(shared.issues.lock().len(), 9, "nine locations stay apart");
        crate::scan::add_passive_issues(
            &shared,
            only(
                &ex("/shop/cart/view", true, &dup, "x"),
                pack::CH_DUPLICATE_COOKIES,
            ),
        );
        let iss = shared.issues.lock().clone();
        assert_eq!(iss.len(), 1);
        assert_eq!(iss[0].path, "/shop");
        assert!(
            iss[0].detail.ends_with(
                "</ul>This issue was found in multiple locations under the reported path."
            ),
            "{}",
            iss[0].detail
        );
        crate::scan::add_passive_issues(
            &shared,
            only(&ex("/other", true, &dup, "x"), pack::CH_DUPLICATE_COOKIES),
        );
        let iss = shared.issues.lock().clone();
        assert_eq!(iss.len(), 1, "a later location is no issue of its own");
        // #2209: it is named, and lies under the reported path.
        assert_eq!(iss[0].path, "/");
        assert!(
            iss[0].detail.contains("<li>/other</li>"),
            "{}",
            iss[0].detail
        );
        // A different identifier is its own group.
        crate::scan::add_passive_issues(
            &shared,
            only(
                &ex(
                    "/other",
                    true,
                    &format!("{HTML}Set-Cookie: j=1\r\nSet-Cookie: j=2\r\n"),
                    "x",
                ),
                pack::CH_DUPLICATE_COOKIES,
            ),
        );
        assert_eq!(shared.issues.lock().len(), 2);
    }

    // ------------------------------------------------------------ R-04 second pass

    /// An exchange with a given request (method line from `req_head`).
    fn ex_req(path: &str, req: &str, headers: &str, body: &str) -> HistEntry {
        let mut e = ex(path, true, headers, body);
        e.req_raw = req.as_bytes().to_vec().into();
        e
    }

    fn names(v: &[ScanIssue]) -> Vec<(String, String)> {
        v.iter()
            .map(|i| (i.name.clone(), i.ident.clone()))
            .collect()
    }

    #[test]
    fn session_token_in_url() {
        let v = only(
            &ex("/app?sessionid=abc123&x=1", true, HTML, "<html></html>"),
            pack::CH_SESSION_TOKEN_URL,
        );
        assert_eq!(
            names(&v),
            [(
                "Session token in URL".to_string(),
                "1|sessionid".to_string()
            )]
        );
        assert_eq!(
            v[0].detail,
            "The URL in the request appears to contain a session token within the query string:<ul><li>https://example.com/app?sessionid=abc123&amp;x=1</li></ul>"
        );
        assert_eq!(
            (v[0].sev.as_str(), v[0].confidence.as_str()),
            ("medium", "Firm")
        );
        // Links in the response (variant 2).
        let v = only(
            &ex(
                "/",
                true,
                HTML,
                "<a href=\"/next?JSESSIONID=XYZ123\">n</a><a href='/b?jsessionid=XYZ123'>b</a>",
            ),
            pack::CH_SESSION_TOKEN_URL,
        );
        assert_eq!(
            names(&v),
            [
                (
                    "Session token in URL".to_string(),
                    "2|JSESSIONID".to_string()
                ),
                (
                    "Session token in URL".to_string(),
                    "2|jsessionid".to_string()
                )
            ]
        );
        assert_eq!(
            v[0].detail,
            "The response contains the following links that appear to contain session tokens:<ul><li>https://example.com/next?JSESSIONID=XYZ123</li></ul>"
        );
        for neg in [
            "/app?q=abc123",
            "/app?token=ab",
            "/app?org.apache.struts.taglib.html.TOKEN=abcdef",
        ] {
            assert!(
                only(
                    &ex(neg, true, HTML, "<a href=/x?id=1>x</a>"),
                    pack::CH_SESSION_TOKEN_URL
                )
                .is_empty(),
                "{neg}"
            );
        }
    }

    #[test]
    fn duplicate_cookies_set() {
        let v = only(
            &ex(
                "/",
                true,
                &format!("{HTML}Set-Cookie: sid=1; Path=/\r\nSet-Cookie: sid=2\r\n"),
                "x",
            ),
            pack::CH_DUPLICATE_COOKIES,
        );
        assert_eq!(
            names(&v),
            [("Duplicate cookies set".to_string(), "sid".to_string())]
        );
        assert_eq!(
            v[0].detail,
            "The application attempted to set the following cookie to multiple values:<ul><li><b>sid</b></li></ul>"
        );
        for neg in [
            "Set-Cookie: sid=1\r\nSet-Cookie: sid=1\r\n",
            "Set-Cookie: a=1\r\nSet-Cookie: b=2\r\n",
            "Set-Cookie: sid=\r\nSet-Cookie: sid=2\r\n",
        ] {
            assert!(
                only(
                    &ex("/", true, &format!("{HTML}{neg}"), "x"),
                    pack::CH_DUPLICATE_COOKIES
                )
                .is_empty(),
                "{neg}"
            );
        }
    }

    #[test]
    fn cross_domain_post_and_file_upload() {
        // burp.Zxro: a POST form to another domain, and a POST form with a
        // named file input. A GET form to another domain is neither.
        let body = "<form method=POST action=\"https://pay.other.net/charge\"><input name=card><input type=password name=pin>\
                    <select name=cur></select><textarea name=note></textarea><button name=go>Pay</button><input type=submit></form>\
                    <form method=post action=/upload><input type=file name=doc><input name=title></form>\
                    <form action=\"https://pay.other.net/search\"><input type=file name=f></form>";
        let e = ex("/shop", true, HTML, body);
        let v = only(&e, pack::CH_CROSS_DOMAIN_POST);
        assert_eq!(
            names(&v),
            [("Cross-domain POST".to_string(), "pay.other.net".to_string())]
        );
        assert_eq!(
            v[0].detail,
            "The page contains a form which POSTs data to the domain <b>pay.other.net</b>. The form contains the following fields:<ul><li>card</li><li>pin</li><li>cur</li><li>note</li><li>go</li></ul>"
        );
        assert_eq!(
            (v[0].sev.as_str(), v[0].confidence.as_str()),
            ("info", "Certain")
        );
        let u = only(&e, pack::CH_FILE_UPLOAD);
        assert_eq!(u.len(), 1, "only the POST form with a file input");
        assert_eq!(
            u[0].detail,
            "The page contains a form which is used to submit a user-supplied file to the following URL:<ul><li>https://example.com/upload</li></ul>Note that WebProbe has not identified any specific security vulnerabilities with this functionality, and you should manually review it to determine whether any problems exist."
        );
        // The same site under another host name is not another domain.
        let same = ex(
            "/",
            true,
            HTML,
            "<form method=post action=\"https://api.example.com/x\"><input name=a></form>",
        );
        assert!(only(&same, pack::CH_CROSS_DOMAIN_POST).is_empty());
        // The password check still sees its fields after the form parser change.
        let pw = ex("/", true, HTML, "<form><input type=password name=p></form>");
        assert_eq!(only(&pw, CH_PASSWORD_GET).len(), 1);
    }

    #[test]
    fn cross_domain_referer_leakage() {
        // burp.Zgk4.ZB: a query string in the request URL and a link the
        // browser would send it to.
        let body = "<a href=\"https://b.other.net/2\">x</a><img src=\"https://b.other.net/1\">\
                    <a rel=\"noreferrer\" href=\"https://skip1.net/\">x</a>\
                    <a referrerpolicy=\" Origin \" href=\"https://skip2.net/\">x</a>\
                    <a href=\"http://downgrade.net/\">x</a><a href=\"https://www.example.com/\">x</a>";
        let e = ex("/search?q=secret", true, HTML, body);
        let v = only(&e, pack::CH_REFERER_LEAK);
        assert_eq!(
            names(&v),
            [(
                "Cross-domain Referer leakage".to_string(),
                "b.other.net".to_string()
            )]
        );
        assert_eq!(
            v[0].detail,
            "The page was loaded from a URL containing a query string:<ul><li>https://example.com/search?q=secret</li></ul>The response contains the following links to other domains:<ul><li>https://b.other.net/1</li><li>https://b.other.net/2</li></ul>"
        );
        assert_eq!(
            (v[0].sev.as_str(), v[0].confidence.as_str()),
            ("info", "Certain")
        );
        // No query string, or a safe policy as the last recognised value.
        assert!(only(&ex("/search", true, HTML, body), pack::CH_REFERER_LEAK).is_empty());
        let policy = |p: &str| {
            let h = format!("{HTML}Referrer-Policy: {p}\r\n");
            only(
                &ex("/search?q=secret", true, &h, body),
                pack::CH_REFERER_LEAK,
            )
            .len()
        };
        assert_eq!(policy("same-origin"), 0);
        assert_eq!(policy("unsafe-url, strict-origin"), 0);
        assert_eq!(policy("strict-origin, unsafe-url"), 1);
        assert_eq!(policy("nonsense"), 1);
        // From an HTTP page the link to HTTP is no downgrade.
        let plain = only(
            &ex("/search?q=secret", false, HTML, body),
            pack::CH_REFERER_LEAK,
        );
        assert_eq!(plain.len(), 2, "b.other.net and downgrade.net");
    }

    #[test]
    fn long_redirection_response() {
        // burp.Zg7g: a 3xx status and a body of at least 2,048 bytes.
        let with = |status: &str, len: usize| {
            let mut e = ex("/", true, HTML, "");
            e.resp_raw = Some(
                format!(
                    "HTTP/1.1 {status}\r\nLocation: /next\r\nContent-Length: {len}\r\n\r\n{}",
                    "a".repeat(len)
                )
                .into_bytes()
                .into(),
            );
            only(&e, pack::CH_LONG_REDIRECT)
        };
        let v = with("302 Found", 2048);
        assert_eq!(v.len(), 1);
        assert_eq!(
            (v[0].sev.as_str(), v[0].confidence.as_str()),
            ("info", "Firm")
        );
        assert!(with("302 Found", 2047).is_empty());
        assert!(with("200 OK", 4096).is_empty());
    }

    #[test]
    fn base64_encoded_data_in_parameter() {
        // burp.Zs8g.ZR: "user=admin;role=1", plain and with its padding escaped.
        let e = ex(
            "/?token=dXNlcj1hZG1pbjtyb2xlPTE=&again=dXNlcj1hZG1pbjtyb2xlPTE%3D&short=YWJj&bin=aaaaaaaaaaaaaaaa&__VIEWSTATE=dXNlcj1hZG1pbjtyb2xlPTE=",
            true,
            HTML,
            "x",
        );
        let v = only(&e, pack::CH_BASE64_PARAM);
        assert_eq!(
            names(&v),
            [
                (
                    "Base64-encoded data in parameter".to_string(),
                    "token".to_string()
                ),
                (
                    "Base64-encoded data in parameter".to_string(),
                    "again".to_string()
                )
            ],
            "under 16 bytes, binary content and __VIEWSTATE are not reported"
        );
        assert_eq!(
            v[0].detail,
            "The following parameter appears to contain Base64-encoded data:<ul><li><b>token = user=admin;role=1</b></li></ul>"
        );
        assert_eq!(
            (v[0].sev.as_str(), v[0].confidence.as_str()),
            ("info", "Firm")
        );
    }

    #[test]
    fn sql_statement_in_request_parameter() {
        // burp.Zmbb: two keywords of one statement form, each a whole word
        // that something follows; %20 counts as a word boundary.
        for q in [
            "q=select+name+from+users",
            "q=SELECT%20a%20FROM%20t",
            "q=insert+into+t+values(1)",
            "a=1&q=update+t+set+a=1",
            "q=delete+from+t+where+1",
        ] {
            let v = only(
                &ex(&format!("/?{q}"), true, HTML, "x"),
                pack::CH_SQL_STATEMENT,
            );
            assert_eq!(v.len(), 1, "{q}");
            assert_eq!(
                (v[0].sev.as_str(), v[0].confidence.as_str()),
                ("medium", "Tentative")
            );
            assert_eq!(v[0].detail, "");
        }
        for q in [
            "q=selection+from+list",
            "q=select+from",
            "q=update+my+settings",
            "q=from+a+select+b",
            "q=preselect+x+from+y",
            "q=select%41+x+from+y",
        ] {
            let v = only(
                &ex(&format!("/?{q}"), true, HTML, "x"),
                pack::CH_SQL_STATEMENT,
            );
            assert!(v.is_empty(), "{q}");
        }
    }

    #[test]
    fn asp_net_viewstate_parser() {
        // burp.Zcnd.ZD (burp.Zpqd 2.x, burp.Zbdj 1.x). Every outcome below
        // is the one Burp's own parser gives for the same value.
        use webprobe_engine_base::viewstate::mac::{State, state};
        let st = |b: &[u8]| state(util::b64_encode(b).as_bytes());
        let cat = |parts: &[&[u8]]| parts.concat();
        let trail = |b: &[u8], n: usize| cat(&[b, &vec![0x5a; n]]);
        // ObjectStateFormatter: Pair(Pair("-123456789", null), null).
        let v2 = cat(&[
            &[0xff, 0x01, 0x0f, 0x0f, 0x05, 0x0a],
            b"-123456789",
            &[0x64, 0x64],
        ]);
        assert_eq!(util::b64_encode(&v2), "/wEPDwUKLTEyMzQ1Njc4OWRk");
        assert_eq!(st(&v2), State::NoMac);
        assert_eq!(st(&trail(&v2, 20)), State::Mac, "HMAC-SHA1");
        assert_eq!(st(&trail(&v2, 32)), State::Mac, "HMAC-SHA256");
        for n in [1, 19, 21, 31, 33] {
            assert_eq!(st(&trail(&v2, n)), State::Errors, "{n} bytes left");
        }
        // Truncated where a token is due: errors. Truncated inside a
        // string, Java's InputStream.read copies what is left: no error.
        assert_eq!(st(&v2[..v2.len() - 1]), State::Errors);
        assert_eq!(
            st(&v2[..12]),
            State::Errors,
            "the inner pair lacks its second value"
        );
        assert_eq!(
            st(&cat(&[&[0xff, 0x01, 0x05, 0x0a], b"-1234"])),
            State::NoMac
        );
        for (bytes, want) in [
            (&[0xff, 0x01, 0x0d][..], State::Errors), // no such token
            (&[0xff, 0x01, 0x19, 0x2b, 0x03], State::NoMac), // type index 3 of 4
            (&[0xff, 0x01, 0x19, 0x2b, 0x04], State::Errors), // type index 4 of 4
            (
                &[0xff, 0x01, 0x16, 0xff, 0xff, 0xff, 0xff, 0x0f],
                State::Errors,
            ), // list of -1
            (
                &[0xff, 0x01, 0x02, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01],
                State::Errors,
            ), // 6-byte int
            (&[0xff, 0x01, 0x1f, 0xfe], State::NoMac), // string table entry 254
            (&[0xff, 0x01, 0x1f, 0xff], State::Errors), // entry 255 of 255
            (
                &[0xff, 0x01, 0x3c, 0x2b, 0x00, 0x03, 0x01, 0x02, 0x64],
                State::NoMac,
            ), // sparse array
            (
                &[0xff, 0x01, 0x3c, 0x2b, 0x00, 0x03, 0x01, 0x03, 0x64],
                State::Errors,
            ), // index 3 of 3
            (&[0xff, 0x01, 0x3c, 0x2b, 0x00, 0x03, 0x04], State::Errors), // 4 items in 3
            (&[0xff, 0x01, 0x32, 0x7f, 0x01], State::NoMac), // short byte array
        ] {
            assert_eq!(st(bytes), want, "{bytes:02x?}");
        }
        // LosFormatter: Triplet("1234567890", null, null), and other shapes.
        let v1 = b"t<1234567890;;>";
        assert_eq!(st(v1), State::NoMac);
        assert_eq!(st(&trail(v1, 20)), State::Mac);
        assert_eq!(st(&trail(v1, 32)), State::Mac);
        assert_eq!(st(&trail(v1, 7)), State::Errors);
        for (text, want) in [
            (&b"t<1234567890;"[..], State::Errors), // truncated
            (b"t<p<l<a;i<x>;\\;;>;o<t>>;b<QUJD>;>", State::NoMac),
            (b"t<b<QQ=>;;>", State::Errors), // not Java Base64
            (b"t<b<QQ==>;;>", State::NoMac),
            (b"t<@1<a;;>;;>", State::NoMac),      // built-in type 1
            (b"t<@5<a;;>;;>", State::Errors),     // no type 5
            (b"t<Foo<x>;50<y>;>", State::NoMac),  // type 50 is Foo
            (b"t<Foo<x>;52<y>;>", State::Errors), // no type 52
            (b"t<<x>;;>", State::Errors),         // empty type name
            (b"h<a;b;c;;>", State::NoMac),
        ] {
            assert_eq!(st(text), want, "{}", String::from_utf8_lossy(text));
        }
        // Not Base64, Base64 of neither format, nothing.
        for raw in ["abc$", "aGVsbG8gd29ybGQ=", "", " /wEPDwUKLTEyMzQ1Njc4OWRk"] {
            assert_eq!(state(raw.as_bytes()), State::Errors, "{raw:?}");
        }
        // Deep nesting is read up to a limit and never exhausts the stack.
        let nested = |n: usize| cat(&[&[0xff, 0x01], &vec![0x0f; n], &vec![0x64; n + 1]]);
        assert_eq!(st(&nested(200)), State::NoMac);
        assert_eq!(st(&nested(100_000)), State::Errors);
        assert_eq!(st(&b"p<".repeat(100_000)), State::Errors);
    }

    #[test]
    fn asp_net_viewstate_without_mac() {
        // burp.Zg3y: the request's __VIEWSTATE parameter, or the field of a
        // page's only form; one issue for both.
        let c = pack::CH_VIEWSTATE_MAC;
        let no_mac = "/wEPDwUKLTEyMzQ1Njc4OWRk";
        let escaped = "%2FwEPDwUKLTEyMzQ1Njc4OWRk";
        let mac = util::b64_encode(
            &[
                &[0xff, 0x01, 0x0f, 0x0f, 0x05, 0x0a][..],
                b"-123456789",
                &[0x64, 0x64],
                &[0x5a; 20],
            ]
            .concat(),
        );
        let check = |v: &[ScanIssue]| {
            assert_eq!(
                names(v),
                [(
                    "ASP.NET ViewState without MAC enabled".to_string(),
                    String::new()
                )]
            );
            assert_eq!(v[0].detail, "");
            assert_eq!(
                (v[0].sev.as_str(), v[0].confidence.as_str()),
                ("low", "Certain")
            );
        };
        let get = |q: &str| only(&ex(&format!("/a.aspx?{q}"), true, HTML, "x"), c);
        let post = |body: &str| {
            let req = format!(
                "POST /a.aspx HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            only(&ex_req("/a.aspx", &req, HTML, "x"), c)
        };
        check(&get(&format!("__VIEWSTATE={no_mac}")));
        // Only a URL-encoded body has its parameters URL-decoded.
        assert!(get(&format!("__VIEWSTATE={escaped}")).is_empty());
        check(&post(&format!("__EVENTTARGET=&__VIEWSTATE={escaped}")));
        assert!(post(&format!("__VIEWSTATE={mac}")).is_empty());
        assert!(
            get("__viewstate=/wEPDwUKLTEyMzQ1Njc4OWRk").is_empty(),
            "the name is exact"
        );
        // The first __VIEWSTATE parameter is the one read.
        assert!(get(&format!("__VIEWSTATE={mac}&__VIEWSTATE={no_mac}")).is_empty());
        // The response: a page with one form.
        let field = |v: &str| {
            format!(
                "<input type=\"hidden\" name=\"__VIEWSTATE\" id=\"__VIEWSTATE\" value=\"{v}\" />"
            )
        };
        let page = |body: &str| only(&ex("/a.aspx", true, HTML, body), c);
        check(&page(&format!(
            "<form method=\"post\" action=\"./a.aspx\">{}</form>",
            field(no_mac)
        )));
        assert!(page(&format!("<form method=post>{}</form>", field(&mac))).is_empty());
        assert!(
            page(&format!(
                "<form>{}</form><form><input name=q></form>",
                field(no_mac)
            ))
            .is_empty(),
            "two forms"
        );
        assert!(
            page("<form><input name=\"__VIEWSTATE\"></form>").is_empty(),
            "no value"
        );
        // Request and response both qualify: still one issue.
        check(&only(
            &ex(
                &format!("/a.aspx?__VIEWSTATE={no_mac}"),
                true,
                HTML,
                &format!("<form>{}</form>", field(no_mac)),
            ),
            c,
        ));
    }

    #[test]
    fn cross_domain_script_include() {
        let body = "<script src=\"https://cdn.other.net/b.js\"></script><script src=\"//cdn.other.net/a.js\"></script>\
                    <script src=\"https://static.example.com/y.js\"></script><img src=\"https://img.other.net/p.png\"><!-- <script src=https://c.evil.org/x.js></script> -->";
        let v = only(&ex("/", true, HTML, body), pack::CH_CROSS_DOMAIN_SCRIPT);
        assert_eq!(
            names(&v),
            [(
                "Cross-domain script include".to_string(),
                "cdn.other.net".to_string()
            )]
        );
        assert_eq!(
            v[0].detail,
            "The response dynamically includes the following scripts from other domains:<ul><li>https://cdn.other.net/a.js</li><li>https://cdn.other.net/b.js</li></ul>"
        );
        assert!(only(
            &ex(
                "/",
                true,
                HTML,
                "<script src=/local.js></script><script src=https://www.example.com/a.js></script>"
            ),
            pack::CH_CROSS_DOMAIN_SCRIPT
        )
        .is_empty());
        // burp.Zw4k.ZU compares the label left of the public suffix.
        assert!(!pack::other_domain(
            "www.example.co.uk",
            "cdn.example.co.uk"
        ));
        assert!(!pack::other_domain("example.com", "example.org"));
        assert!(pack::other_domain("example.com", "evil.com"));
        assert!(pack::other_domain("localhost", "127.0.0.1"));
    }

    #[test]
    fn cookie_scoped_to_parent_domain() {
        let mut e = ex(
            "/",
            true,
            &format!(
                "{HTML}Set-Cookie: sessionid=abcdef; Domain=example.com\r\nSet-Cookie: pref=dark-mode; Domain=.example.com\r\n"
            ),
            "x",
        );
        e.host = "www.example.com".into();
        let v = only(&e, pack::CH_COOKIE_PARENT_DOMAIN);
        assert_eq!(
            names(&v),
            [
                (
                    "Cookie scoped to parent domain".to_string(),
                    "Session: sessionid".to_string()
                ),
                (
                    "Cookie scoped to parent domain".to_string(),
                    "Other: pref".to_string()
                )
            ]
        );
        assert_eq!(
            (
                v[0].sev.as_str(),
                v[0].confidence.as_str(),
                v[1].sev.as_str(),
                v[1].confidence.as_str()
            ),
            ("low", "Firm", "info", "Certain")
        );
        assert_eq!(
            v[0].detail,
            "The following cookie was issued by the application and is scoped to a parent of the issuing domain:<ul><li><b>sessionid</b></li></ul>The cookie appears to contain a session token, which may increase the risk associated with this issue. You should review the contents of the cookie to determine its function."
        );
        for neg in [
            "sessionid=abcdef; Domain=www.example.com",
            "sessionid=ab; Domain=example.com",
            "sessionid=abcdef; Domain=example.com; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
            "sessionid=abcdef; Domain=example.com; Max-Age=0",
            "sessionid=abcdef",
            // #2183: a Domain without a name is ignored by browsers.
            "sessionid=abcdef; Domain=",
            "sessionid=abcdef; Domain=.",
        ] {
            let mut e = ex("/", true, &format!("{HTML}Set-Cookie: {neg}\r\n"), "x");
            e.host = "www.example.com".into();
            assert!(only(&e, pack::CH_COOKIE_PARENT_DOMAIN).is_empty(), "{neg}");
        }
    }

    const LOGIN: &str =
        "<form method=post action=\"/login\"><input name=user><input type=password name=pw></form>";

    fn post_login(pw: &str, headers: &str, body: &str) -> HistEntry {
        let form = format!("user=bob&pw={pw}");
        ex_req(
            "/login",
            &format!(
                "POST /login HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{form}",
                form.len()
            ),
            headers,
            body,
        )
    }

    fn with_state(
        e: &HistEntry,
        st: &webprobe_scan_state::passive_state::PassiveState,
    ) -> Vec<ScanIssue> {
        run_passive_in(e, &|id| id.starts_with("passive.password-"), Some(st))
    }

    #[test]
    fn passwords_in_cookie_url_query_and_later_responses() {
        let st = webprobe_scan_state::passive_state::PassiveState::default();
        assert!(with_state(&ex("/", true, HTML, LOGIN), &st).is_empty());
        // The response to the login sets the password in a cookie.
        let v = with_state(
            &post_login(
                "S3cretPass",
                &format!("{HTML}Set-Cookie: remember=S3cretPass\r\n"),
                "ok",
            ),
            &st,
        );
        assert_eq!(
            names(&v),
            [("Password value set in cookie".to_string(), String::new())]
        );
        // ... or in a link's query string.
        let v = with_state(
            &post_login(
                "S3cretPass",
                HTML,
                "<a href=\"/welcome?pw=S3cretPass\">go</a>",
            ),
            &st,
        );
        assert_eq!(
            names(&v),
            [(
                "Password returned in URL query string".to_string(),
                String::new()
            )]
        );
        assert_eq!(
            (v[0].sev.as_str(), v[0].confidence.as_str()),
            ("low", "Firm")
        );
        // A plain echo in the login response is not reported (burp.Zcn0.ZO
        // stops for the submitting response).
        assert!(with_state(&post_login("S3cretPass", HTML, "<p>S3cretPass</p>"), &st).is_empty());
        // Later responses on the host: an attribute value (Firm), a
        // standalone occurrence (Tentative), a glued one (nothing).
        let later = |body: &str| with_state(&ex("/profile", true, HTML, body), &st);
        let v = later("<input name=p value=\"S3cretPass\">");
        assert_eq!(
            (
                v[0].name.as_str(),
                v[0].confidence.as_str(),
                v[0].evidence.len()
            ),
            ("Password returned in later response", "Firm", 2)
        );
        assert_eq!(
            later("<p>your password is S3cretPass.</p>")[0].confidence,
            "Tentative"
        );
        assert!(later("<p>xS3cretPassx</p>").is_empty());
        assert!(later("<p>nothing</p>").is_empty());
        // Another host knows nothing; no state, no check.
        let mut other = ex("/profile", true, HTML, "<p> S3cretPass </p>");
        other.host = "other.com".into();
        assert!(with_state(&other, &st).is_empty());
        assert!(
            only(
                &ex("/profile", true, HTML, "<p> S3cretPass </p>"),
                pack::CH_PASSWORD_LATER
            )
            .is_empty()
        );
        // A placeholder value is not tracked.
        let st2 = webprobe_scan_state::passive_state::PassiveState::default();
        with_state(&ex("/", true, HTML, LOGIN), &st2);
        assert!(
            with_state(
                &post_login(
                    "password",
                    &format!("{HTML}Set-Cookie: c=password\r\n"),
                    "ok"
                ),
                &st2
            )
            .is_empty()
        );
    }

    #[test]
    fn a_film_is_no_source_code() {
        let body = "\0\0\0 ftypisom\0<?php echo $secret; ?>\u{1}\u{2}\0";
        let found = |ct: &str| {
            let head = format!("Content-Type: {ct}\r\n");
            only(&ex("/film", true, &head, body), pack::CH_SOURCE_CODE).len()
        };
        assert_eq!(found("video/mp4"), 0);
        assert_eq!(found("application/octet-stream"), 1);
    }

    #[test]
    fn source_code_disclosure() {
        let v = only(
            &ex(
                "/p",
                true,
                HTML,
                "<p>x</p><?php echo $secret; ?> and <% Response.Write(x) %>",
            ),
            pack::CH_SOURCE_CODE,
        );
        assert_eq!(v.len(), 1);
        assert_eq!(
            v[0].detail,
            "The application appears to disclose some server-side source code written in PHP and ASP."
        );
        assert_eq!(
            (v[0].sev.as_str(), v[0].confidence.as_str()),
            ("low", "Tentative")
        );
        assert_eq!(pack::code_blocks(b"<jsp:include page=\"x\"/>"), (1, 4));
        // Openers without an end, and an end with no letter before it.
        let started = std::time::Instant::now();
        assert_eq!(pack::code_blocks(&b"<?a".repeat(400_000)), (0, 0));
        let mut digits = b"<%1 ".repeat(300_000);
        digits.extend_from_slice(b"%>");
        assert_eq!(pack::code_blocks(&digits), (0, 0));
        assert!(started.elapsed() < std::time::Duration::from_secs(60));
        for neg in [
            "<?xml version='1.0'?><a/>",
            "<% %>",
            "<?= 1 ?>",
            "a < b and c > d",
        ] {
            assert!(
                only(&ex("/p", true, HTML, neg), pack::CH_SOURCE_CODE).is_empty(),
                "{neg}"
            );
        }
        // Burp asks whether the stated OR the sniffed type is text
        // (Zgph.ZX), so a text body under an image type still counts.
        assert_eq!(
            only(
                &ex(
                    "/p",
                    true,
                    "Content-Type: image/png\r\n",
                    "<?php echo $a; ?>"
                ),
                pack::CH_SOURCE_CODE
            )
            .len(),
            1
        );
    }

    #[test]
    fn serialized_object_in_http_message() {
        // Java (Base64 of AC ED 00 05 ...) in a query parameter.
        let v = only(
            &ex("/?data=rO0ABXQAA2FiYw%3D%3D", true, HTML, "x"),
            pack::CH_SERIALIZED,
        );
        assert_eq!(
            names(&v),
            [(
                "Serialized object in HTTP message".to_string(),
                "0|data".to_string()
            )]
        );
        assert_eq!(
            v[0].detail,
            "The parameter <b>data</b> appears to contain a serialized <b>Java object</b>."
        );
        assert_eq!(
            (v[0].sev.as_str(), v[0].confidence.as_str()),
            ("high", "Firm")
        );
        // PHP in a cookie, Python 3 pickle in a link.
        let req = "GET / HTTP/1.1\r\nHost: example.com\r\nCookie: cart=a%3A1%3A%7Bs%3A1%3A%22a%22%3Bi%3A1%3B%7D\r\n\r\n";
        let v = only(
            &ex_req("/", req, HTML, "<a href=\"/x?obj=gAN9cQAu\">x</a>"),
            pack::CH_SERIALIZED,
        );
        assert_eq!(
            v.iter().map(|i| i.detail.as_str()).collect::<Vec<_>>(),
            [
                "The parameter <b>cart</b> appears to contain a serialized <b>PHP object</b>.",
                "The parameter <b>obj</b> appears to contain a serialized <b>Python 3 object</b>."
            ]
        );
        assert!(
            only(
                &ex(
                    "/?data=hello&n=12345",
                    true,
                    HTML,
                    "<a href=/x?q=abcd>x</a>"
                ),
                pack::CH_SERIALIZED
            )
            .is_empty()
        );
        // burp.Zb0_ shapes.
        use pack::php::serialized;
        for ok in [
            &b"a:2:{s:1:\"a\";i:1;s:1:\"b\";b:0;}"[..],
            b"O:8:\"stdClass\":1:{s:1:\"x\";N;}",
            b"i:12;",
            b"s:0:\"\";",
        ] {
            assert!(serialized(ok), "{}", String::from_utf8_lossy(ok));
        }
        for bad in [
            &b"s:3:\"ab\";"[..],
            b"hello",
            b"d:1.5;",
            b"a:1:{i:1;",
            b"b:2;",
        ] {
            assert!(!serialized(bad), "{}", String::from_utf8_lossy(bad));
        }
        assert_eq!(
            pack::serialized_kind(b"--- !ruby/object:Gem\nfoo: 1\n..."),
            Some(5)
        );
        assert_eq!(pack::serialized_kind(&[4, 8, b'o', b'\n']), Some(4));
    }

    #[test]
    fn content_type_and_sid_extras_are_hidden_unless_extras_are_on() {
        // An empty Content-Type value and a comma list of types.
        let empty = only(
            &ex("/a", false, "Content-Type: \r\n", "<html>x</html>"),
            CH_CT_MISSING,
        );
        assert_eq!(empty.len(), 1);
        assert!(empty[0].ident.starts_with("wp-extra|"));
        assert!(!crate::scan::passive_merge::burp_visible(&empty[0]));
        let list = only(
            &ex(
                "/b",
                false,
                "Content-Type: text/html, application/json\r\n",
                "<html>x</html>",
            ),
            CH_CT_MULTI,
        );
        assert_eq!(list.len(), 1);
        assert!(!crate::scan::passive_merge::burp_visible(&list[0]));
        // Burp's own cases stay Burp's, with no extra beside them.
        let two = only(
            &ex(
                "/c",
                false,
                "Content-Type: text/html\r\nContent-Type: application/json\r\n",
                "<html>x</html>",
            ),
            CH_CT_MULTI,
        );
        assert_eq!(two.len(), 1);
        assert!(crate::scan::passive_merge::burp_visible(&two[0]));
        assert!(only(&ex("/d", false, HTML, "<html>x</html>"), CH_CT_MULTI).is_empty());
        // sid: a token-like value only.
        let sid = only(
            &ex("/s?sid=abc123def456", false, HTML, "<html></html>"),
            pack::CH_SESSION_TOKEN_URL,
        );
        assert_eq!(sid.len(), 1);
        assert_eq!(sid[0].ident, "wp-extra|1|sid");
        assert!(
            only(
                &ex("/s?sid=42", false, HTML, "<html></html>"),
                pack::CH_SESSION_TOKEN_URL
            )
            .is_empty()
        );
        assert!(
            only(
                &ex("/s?sid=english", false, HTML, "<html></html>"),
                pack::CH_SESSION_TOKEN_URL
            )
            .is_empty()
        );
    }

    #[test]
    fn jwt_in_url_extra() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJl";
        let v = only(
            &ex(&format!("/jw/url?t={jwt}&x=1"), true, HTML, "<html></html>"),
            pack::CH_JWT_IN_URL,
        );
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].name, "Session token in URL");
        assert_eq!(v[0].ident, "wp-extra|jwt|t");
        assert!(!crate::scan::passive_merge::burp_visible(&v[0]));
        // A name Burp's rule knows is Burp's own issue; a value that is not
        // a JWT is nothing.
        for path in [format!("/a?token={jwt}"), "/a?t=abc.def.ghi".to_string()] {
            assert!(only(&ex(&path, true, HTML, "<html></html>"), pack::CH_JWT_IN_URL).is_empty());
        }
    }

    #[test]
    fn db_connection_uri_extra() {
        let v = only(
            &ex(
                "/api/debug",
                true,
                "Content-Type: application/json\r\n",
                r#"{"db":"mysql://user:password@db.internal:3306/shop"}"#,
            ),
            pack::CH_DB_CONNECTION_URI,
        );
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].name, "Database connection string disclosed");
        assert!(v[0].detail.contains("db.internal:3306"));
        assert!(!crate::scan::passive_merge::burp_visible(&v[0]));
        for body in [
            "postgres://app:***@db/x",
            "mongodb://u:${DB_PASS}@h/x",
            "https://user:pw@example.com/",
            "mysql://nouser@h/x",
        ] {
            assert!(
                only(&ex("/e", true, HTML, body), pack::CH_DB_CONNECTION_URI).is_empty(),
                "{body}"
            );
        }
    }

    #[test]
    fn react2shell_version_extra() {
        let page = |src: &str| ex("/", true, HTML, &format!("<script src=\"{src}\"></script>"));
        let v = only(
            &page("/static/js/react-19.1.0.production.min.js"),
            pack::CH_REACT2SHELL_VERSION,
        );
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].confidence, "Tentative");
        assert!(!crate::scan::passive_merge::burp_visible(&v[0]));
        for safe in [
            "/static/js/react-19.1.2.production.min.js",
            "https://unpkg.com/react@18.2.0/umd/react.production.min.js",
            "/js/preact-19.1.0.js",
        ] {
            assert!(
                only(&page(safe), pack::CH_REACT2SHELL_VERSION).is_empty(),
                "{safe}"
            );
        }
        assert_eq!(
            only(
                &page("https://unpkg.com/react-dom@19.2.0/umd/react-dom.js"),
                pack::CH_REACT2SHELL_VERSION
            )
            .len(),
            1
        );
    }

    #[test]
    fn database_connection_string_disclosed() {
        let v = only(
            &ex(
                "/e",
                true,
                HTML,
                "<pre>Server=db01;Database=shop;User Id=sa;Password=hunter2;</pre>",
            ),
            pack::CH_DB_CONNECTION,
        );
        assert_eq!(
            names(&v),
            [(
                "Database connection string disclosed".to_string(),
                "server=db01;database=shop;userid=sa;password=hunter2;".to_string()
            )]
        );
        assert_eq!(v[0].sev, "medium");
        assert_eq!(
            v[0].detail,
            "The following database connection string was disclosed in the response:<ul><li>server=db01;database=shop;userid=sa;password=hunter2;</li></ul>The connection string appears to contain:<ul><li>Database name or location</li><li>Username</li><li>Password</li></ul>"
        );
        // Only an unvalued known key: info.
        let v = only(
            &ex(
                "/e",
                true,
                HTML,
                "<pre>Data Source=x;Integrated Security=;    </pre>",
            ),
            pack::CH_DB_CONNECTION,
        );
        assert_eq!((v.len(), v[0].sev.as_str()), (1, "info"));
        for neg in [
            "<p>server=nginx and more text here</p>",
            "<p>Driver=x;Color=blue;Size=2 padding padding</p>",
        ] {
            assert!(
                only(&ex("/e", true, HTML, neg), pack::CH_DB_CONNECTION).is_empty(),
                "{neg}"
            );
        }
        assert_eq!(pack::db_strings(b"provider=sqloledb;data source=srv;initial catalog=x;uid=u;pwd= ;'....................", usize::MAX).1, 2 | 4, "the first pair (provider=) is skipped; an empty pwd counts but adds no flag");
    }

    #[test]
    fn only_a_body_a_form_can_send_misses_a_csrf_token() {
        let post = |kind: &str, body: &str| {
            let req = format!("POST /login HTTP/1.1\r\nHost: example.com\r\n{kind}\r\n{body}");
            let e = ex_req("/login", &req, "Content-Type: text/html\r\n", "hello");
            only(&e, CH_CSRF).len()
        };
        let form = "user=a&password=b";
        for kind in [
            "Content-Type: application/x-www-form-urlencoded\r\n",
            "content-type: Application/X-WWW-Form-Urlencoded; charset=UTF-8\r\n",
            "Content-Type: text/plain\r\n",
            "",
        ] {
            assert_eq!(post(kind, form), 1, "{kind}");
        }
        assert_eq!(
            post(
                "Content-Type: application/json\r\n",
                r#"{"user":"a","password":"b"}"#
            ),
            0
        );
    }

    #[test]
    fn graphql_endpoint_found_requires_query_and_graphql_response() {
        let req = "POST /graphql HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/json\r\nContent-Length: 27\r\n\r\n{\"query\":\"query{__typename}\"}";
        let found = ex_req(
            "/graphql",
            req,
            "Content-Type: application/json\r\n",
            r#"{"data":{"__typename":"Query"}}"#,
        );
        assert_eq!(only(&found, CH_GRAPHQL_ENDPOINT_FOUND).len(), 1);
        let ordinary = ex_req(
            "/graphql",
            req,
            "Content-Type: application/json\r\n",
            r#"{"ordinary":true}"#,
        );
        assert!(only(&ordinary, CH_GRAPHQL_ENDPOINT_FOUND).is_empty());
        let no_query = ex_req(
            "/graphql",
            "POST /graphql HTTP/1.1\r\nHost: example.com\r\nContent-Length: 2\r\n\r\n{}",
            "Content-Type: application/json\r\n",
            r#"{"data":{}}"#,
        );
        assert!(only(&no_query, CH_GRAPHQL_ENDPOINT_FOUND).is_empty());
    }

    /// The new pack, each switched off in the scan configuration.
    #[test]
    fn content_type_incorrectly_stated() {
        // burp.Zf9p.ZT with burp.Zwgu's sniffing and burp.Zen8's browser
        // model. The browser sets were checked against the reference jar
        // (burp.Zh63 and burp.Zw8c run on the same responses).
        const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR";
        let run = |path: &str, headers: &str, body: &[u8]| {
            let mut e = ex(path, true, "", "");
            let mut r = format!(
                "HTTP/1.1 200 OK\r\n{headers}Content-Length: {}\r\n\r\n",
                body.len()
            )
            .into_bytes();
            r.extend_from_slice(body);
            e.resp_raw = Some(r.into());
            only(&e, pack::CH_CT_MISSTATED)
        };
        let ct = |t: &str| format!("Content-Type: {t}\r\n");
        let detail = |path: &str, headers: &str, body: &[u8]| {
            let v = run(path, headers, body);
            assert_eq!(v.len(), 1, "{headers:?} {body:?}");
            v[0].detail.clone()
        };
        // The ".html" ending is read from the path without its query, for
        // the browser sets and for the text alike (burp.Zmac.Zt).
        assert_eq!(
            detail("/a?x=1.html", "Content-Type: plain\r\n", PNG),
            detail("/a", "Content-Type: plain\r\n", PNG)
        );
        assert_eq!(
            detail("/a.html?x=1", "Content-Type: plain\r\n", PNG),
            detail("/a.html", "Content-Type: plain\r\n", PNG)
        );
        assert_ne!(
            detail("/a.html", "Content-Type: plain\r\n", PNG),
            detail("/a", "Content-Type: plain\r\n", PNG)
        );
        let head = |stated: &str, inferred: &str| {
            format!(
                "The response states that the content type is <b>{stated}</b>. However, it actually appears to contain <b>{inferred}</b>.<br><br>"
            )
        };
        let listed = "The following browsers may interpret the response as HTML:<ul>";
        let (ie, ie_c) = (
            "<li>Internet Explorer 11</li>",
            "<li>Internet Explorer 11 (Compatibility Mode)</li>",
        );
        let others = "<li>Chrome</li><li>Firefox</li><li>Opera</li><li>Safari</li>";
        let if_html = " the URL path can be manipulated to end with &quot;.html&quot;, the following browsers may interpret the response as HTML:<ul>";

        // text/plain: Internet Explorer 11 in compatibility mode; the
        // stated type loses its parameters.
        let v = run("/a", &ct("text/plain; charset=utf-8"), PNG);
        assert_eq!(
            names(&v),
            [("Content type incorrectly stated".to_string(), String::new())]
        );
        assert_eq!(
            (v[0].sev.as_str(), v[0].confidence.as_str()),
            ("low", "Firm")
        );
        assert_eq!(
            v[0].detail,
            format!("{}{listed}{ie_c}</ul>", head("text/plain", "a PNG image"))
        );
        // text/html: every browser.
        let gif = b"GIF89a\x01\0\x01\0\x80\0\0";
        assert_eq!(
            detail("/a", &ct("text/html; charset=utf-8"), gif),
            format!(
                "{}All browsers may interpret the response as HTML.",
                head("text/html", "a GIF image")
            )
        );
        assert_eq!(
            detail("/a", &ct("application/octet-stream"), PNG),
            format!(
                "{}{listed}{ie}{ie_c}<li>Edge</li></ul>",
                head("application/octet-stream", "a PNG image")
            )
        );
        // A type without "/" (burp.Zr1o.ZX): more browsers at a ".html"
        // path, which burp.Zw8c.ZD matches ignoring case.
        assert_eq!(
            detail("/a", &ct("x<y"), PNG),
            format!(
                "{}{listed}{others}</ul>Additionally, if{if_html}{ie}{ie_c}</ul>",
                head("x&lt;y", "a PNG image")
            )
        );
        let at_html = format!(
            "{}{listed}<li>Chrome</li><li>Firefox</li><li>Opera</li>{ie}{ie_c}<li>Safari</li></ul>",
            head("foo", "a PNG image")
        );
        assert_eq!(detail("/x.html", &ct("foo"), PNG), at_html);
        assert_eq!(detail("/x.HTML", &ct("foo"), PNG), at_html);
        // Only at a ".html" path (burp.Zr1o.ZP).
        assert_eq!(
            detail("/a", &ct("application/zip"), PNG),
            format!(
                "{}If{if_html}{ie}{ie_c}</ul>",
                head("application/zip", "a PNG image")
            )
        );
        // No browser renders it as HTML: nosniff (the first such header
        // counts), an image type (burp.Z_0), JSON (burp.Za2), a JSON type
        // served as an attachment (burp.Zsto), a type Burp lists with no
        // browser (burp.Zr1o.Ze).
        let plain = ct("text/plain");
        for h in [
            format!("{plain}X-Content-Type-Options: nosniff\r\n"),
            format!("{plain}x-content-type-options:  NOSNIFF \r\n"),
            ct("image/jpeg"),
            ct("application/json"),
            format!("{}Content-Disposition: attachment\r\n", ct("text/x-json")),
            ct("text/css"),
            ct("application/xml"),
        ] {
            assert!(run("/a", &h, PNG).is_empty(), "{h:?}");
        }
        assert_eq!(
            run(
                "/a",
                &format!("{plain}X-Content-Type-Options: x\r\nX-Content-Type-Options: nosniff\r\n"),
                PNG
            )
            .len(),
            1
        );
        assert_eq!(run("/a", &ct("text/x-json"), PNG).len(), 1);
        // The stated type is the inferred one.
        assert!(run("/a", &ct("image/png"), PNG).is_empty());

        // burp.Zwgu: the magic numbers, after a byte-order mark.
        let sniffed = |body: &[u8]| {
            run("/a", &plain, body)
                .first()
                .map(|i| i.detail.split("<b>").nth(2).unwrap_or("").to_string())
        };
        let jpeg = |len: usize| {
            let mut b = vec![0xFF, 0xD8, 0xFF, 0xE0];
            b.resize(len - 2, b'A');
            b.extend_from_slice(&[0xFF, 0xD9]);
            b
        };
        for (body, inferred) in [
            (jpeg(9), "a JPEG image"),
            (jpeg(10_000), "a JPEG image"),
            (b"GIF89a hello\xe9".to_vec(), "a GIF image"),
            (b"BM\x09\x01\x02\x03".to_vec(), "a BMP image"),
            (b"IIB\0\x01\x02\x03".to_vec(), "a TIFF image"),
            (b"CWS\x09\x01\x02\x03".to_vec(), "a flash object"),
            (b"wOFF\0\x01\0\0\0\0".to_vec(), "a WOFF font"),
            ([b"\xEF\xBB\xBF", PNG].concat(), "a PNG image"),
            ([b"\xFF\xFE", PNG].concat(), "a PNG image"),
        ] {
            assert_eq!(
                sniffed(&body),
                Some(format!("{inferred}</b>.<br><br>{listed}{ie_c}</ul>")),
                "{body:?}"
            );
        }
        let mut no_end = jpeg(9);
        no_end[8] = 0xD8;
        for body in [
            no_end,
            // Only the first 10,000 bytes are sniffed, so the end marker
            // is cut off.
            jpeg(10_001),
            // No control byte, or a body of 5 bytes.
            b"GIF89a hello world".to_vec(),
            b"GIF\x01\x02".to_vec(),
            // The real TIFF magic is not Burp's.
            b"II*\0\x01\x02\x03".to_vec(),
            Vec::new(),
        ] {
            assert_eq!(sniffed(&body), None, "{body:?}");
        }

        // burp.Zf9p.ZT's gates: a redirect, no or several stated types; a
        // repeated statement is one type, and the last distinct value counts.
        let mut redirect = ex("/a", true, "", "");
        let mut raw = format!("HTTP/1.1 302 Found\r\n{plain}Location: /b\r\n\r\n").into_bytes();
        raw.extend_from_slice(PNG);
        redirect.resp_raw = Some(raw.into());
        assert!(only(&redirect, pack::CH_CT_MISSTATED).is_empty());
        assert!(run("/a", "", PNG).is_empty());
        assert!(run("/a", &format!("{plain}{}", ct("text/css")), PNG).is_empty());
        // The parameters count for the stated type ("image" and "png"
        // state a PNG image); a repeated value keeps its first position.
        let png_named = ct("text/plain; n=image.png");
        assert!(run("/a", &format!("{plain}{png_named}"), PNG).is_empty());
        assert_eq!(
            detail("/a", &format!("{png_named}{plain}{png_named}"), PNG),
            format!("{}{listed}{ie_c}</ul>", head("text/plain", "a PNG image"))
        );
    }

    #[test]
    fn switching_off_the_second_pass() {
        crate::register();
        let shared = crate::net::Shared::new();
        let mut parent = ex(
            "/",
            true,
            &format!("{HTML}Set-Cookie: sessionid=abcdef; Domain=example.com\r\n"),
            "x",
        );
        parent.host = "www.example.com".into();
        let cases: Vec<(CheckDef, HistEntry)> = vec![
            (
                pack::CH_SESSION_TOKEN_URL,
                ex("/app?sessionid=abc123", true, HTML, "x"),
            ),
            (
                pack::CH_DUPLICATE_COOKIES,
                ex(
                    "/",
                    true,
                    &format!("{HTML}Set-Cookie: a=1\r\nSet-Cookie: a=2\r\n"),
                    "x",
                ),
            ),
            (
                pack::CH_CROSS_DOMAIN_SCRIPT,
                ex(
                    "/",
                    true,
                    HTML,
                    "<script src=https://evil.net/a.js></script>",
                ),
            ),
            (pack::CH_COOKIE_PARENT_DOMAIN, parent),
            (
                pack::CH_SOURCE_CODE,
                ex("/", true, HTML, "<?php echo $a; ?>"),
            ),
            (
                pack::CH_SERIALIZED,
                ex("/?d=rO0ABXQAA2FiYw%3D%3D", true, HTML, "x"),
            ),
            (
                pack::CH_DB_CONNECTION,
                ex("/", true, HTML, "<p>Server=a;Database=b;Uid=c;Pwd=d;</p>"),
            ),
        ];
        let check = |c: CheckDef, e: &HistEntry| {
            *crate::scan_config::shared_config(&shared).lock() = Default::default();
            assert!(
                crate::scan::passive_check_for(&shared, e)
                    .iter()
                    .any(|i| i.name == c.name),
                "{} on",
                c.id
            );
            crate::scan_config::shared_config(&shared)
                .lock()
                .disabled_checks
                .insert(c.id.to_string());
            assert!(
                !crate::scan::passive_check_for(&shared, e)
                    .iter()
                    .any(|i| i.name == c.name),
                "{} off",
                c.id
            );
        };
        for (c, e) in &cases {
            check(*c, e);
        }
        // The password trio share project state on `Shared::passive`.
        crate::scan::passive_check_for(&shared, &ex("/", true, HTML, LOGIN));
        check(
            pack::CH_PASSWORD_COOKIE,
            &post_login(
                "S3cretPass",
                &format!("{HTML}Set-Cookie: r=S3cretPass\r\n"),
                "ok",
            ),
        );
        check(
            pack::CH_PASSWORD_URL_QUERY,
            &post_login("S3cretPass", HTML, "<a href=/w?pw=S3cretPass>w</a>"),
        );
        check(
            pack::CH_PASSWORD_LATER,
            &ex("/profile", true, HTML, "<input value=S3cretPass>"),
        );
    }
}

#[cfg(test)]
mod static_js_tests {
    use crate::net::HistEntry;

    /// Through the passive scan entry point: nothing unless the setting
    /// is on, and each check can still be switched off on its own.
    #[test]
    fn the_static_js_checks_run_only_when_the_setting_is_on() {
        crate::register();
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<script>document.write(location.hash);</script>".to_vec();
        let entry = crate::net::HistEntry {
            id: 7,
            host: "shop.test".into(),
            path: "/p?x=1".into(),
            resp_raw: Some(raw.into()),
            ..Default::default()
        };
        let mut config = crate::scan_config::ScanConfig::default();
        let run = |config: &crate::scan_config::ScanConfig| {
            crate::scan::passive_check_with(&entry, &|id| config.check_enabled(id), None)
                .into_iter()
                .filter(|i| i.name == "Cross-site scripting (DOM-based)")
                .collect::<Vec<_>>()
        };
        assert!(!config.check_enabled("passive.static-js.xss"));
        assert!(run(&config).is_empty(), "off by default");
        config.static_js = true;
        let found = run(&config);
        assert_eq!(found.len(), 1);
        assert_eq!(
            (found[0].host.as_str(), found[0].path.as_str()),
            ("shop.test", "/p")
        );
        assert_eq!(found[0].type_id, 0x0020_0310);
        assert_eq!(
            (found[0].sev.as_str(), found[0].confidence.as_str()),
            ("high", "Firm")
        );
        assert_eq!(found[0].evidence.len(), 1);
        config
            .disabled_checks
            .insert("passive.static-js.xss".into());
        assert!(run(&config).is_empty(), "one family switched off");
        // The setting is saved with the project and read back.
        let mut saved = crate::scan_config::ProjectScanner::default();
        config.save_into(&mut saved);
        assert!(saved.static_js_analysis);
        assert!(crate::scan_config::ScanConfig::from_saved(&saved).static_js);
        let old: crate::scan_config::ProjectScanner = serde_json::from_str("{}").unwrap();
        assert!(
            !old.static_js_analysis,
            "an older project loads with it off"
        );
        // The time per item: Burp's 30 s unless set, saved only when it
        // differs, and 0 runs no static analysis at all.
        let loaded = crate::scan_config::ScanConfig::from_saved(&old);
        assert_eq!(loaded.static_js_seconds, 30);
        assert_eq!(saved.static_js_seconds, None);
        config.disabled_checks.clear();
        config.static_js_seconds = 600;
        config.save_into(&mut saved);
        assert_eq!(saved.static_js_seconds, Some(600));
        let back = crate::scan_config::ScanConfig::from_saved(&saved);
        assert_eq!(back.static_js_budget().as_secs(), 600);
        assert_eq!(run(&back).len(), 1);
        config.static_js_seconds = 0;
        assert!(!config.check_enabled("passive.static-js.xss"));
        assert!(run(&config).is_empty(), "no time, no analysis");
    }

    fn exchange(path: &str, content_type: &str, body: &str) -> HistEntry {
        HistEntry {
            host: "shop.test".into(),
            port: 80,
            path: path.into(),
            method: "GET".into(),
            req_raw: format!("GET {path} HTTP/1.1\r\nHost: shop.test\r\n\r\n")
                .into_bytes()
                .into(),
            resp_raw: Some(
                format!("HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\n\r\n{body}")
                    .into_bytes()
                    .into(),
            ),
            ..Default::default()
        }
    }

    #[test]
    fn a_page_and_its_external_script_are_one_program_in_either_order() {
        crate::register();
        let page = exchange(
            "/shop/p?id=1",
            "text/html",
            "<script src=\"../js/util.js\"></script><script>show(location.hash)</script>",
        );
        let script = exchange(
            "/js/util.js",
            "application/javascript",
            "function show(v) { document.write(v); }",
        );
        let run = |state: &webprobe_scan_state::passive_state::PassiveState, e: &HistEntry| {
            crate::scan::passive_check_budgeted(
                e,
                &|id| id.starts_with(webprobe_js_static::js_static::report::ID_PREFIX),
                Some(state),
                std::time::Duration::from_secs(60),
            )
        };
        // The script first (a scan fetches it before auditing the page).
        let state = webprobe_scan_state::passive_state::PassiveState::default();
        assert!(run(&state, &script).is_empty(), "no flow inside the file");
        let found = run(&state, &page);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].name, "Cross-site scripting (DOM-based)");
        assert_eq!(found[0].path, "/shop/p");
        assert!(found[0].detail.contains("http://shop.test/js/util.js"));

        // The page first (a browser asks for it before its scripts): the
        // issue is raised when the script arrives, on the page, with the
        // page's messages as evidence, and once.
        let state = webprobe_scan_state::passive_state::PassiveState::default();
        assert!(run(&state, &page).is_empty(), "the file is not known yet");
        let found = run(&state, &script);
        assert_eq!(found.len(), 1);
        assert_eq!(
            (found[0].host.as_str(), found[0].path.as_str()),
            ("shop.test", "/shop/p")
        );
        assert_eq!(found[0].evidence.len(), 1);
        assert_eq!(&found[0].evidence[0].request[..], &page.req_raw[..]);
        assert!(run(&state, &script).is_empty(), "the page waits no longer");

        // Without cross-response state each response stands alone.
        let alone = crate::scan::passive_check_with(
            &page,
            &|id| id.starts_with(webprobe_js_static::js_static::report::ID_PREFIX),
            None,
        );
        assert!(alone.is_empty());
        // Loading a project forgets the scripts.
        let state = webprobe_scan_state::passive_state::PassiveState::default();
        run(&state, &script);
        state.clear();
        assert!(run(&state, &page).is_empty());
    }
}

#[cfg(test)]
mod pem_body_tests {
    use super::pem_body;

    #[test]
    fn a_key_body_is_read_once_and_padding_ends_a_run() {
        let started = std::time::Instant::now();
        let long = vec![b'A'; 1_000_000];
        assert!(pem_body(&long, 0, long.len()));
        assert!(started.elapsed() < std::time::Duration::from_secs(60));
        let lines = format!("{}\n", "k".repeat(64)).repeat(4);
        assert!(pem_body(lines.as_bytes(), 0, lines.len()));
        assert!(!pem_body(lines.as_bytes(), 0, 195), "three lines");
        // Runs of at most 20 do not count, and `=` ends one two places on.
        let short = "abcdefghijklmnop ".repeat(40);
        assert!(!pem_body(short.as_bytes(), 0, short.len()));
        let padded = format!("{}=", "k".repeat(12)).repeat(40);
        assert!(!pem_body(padded.as_bytes(), 0, padded.len()));
    }
}

#[cfg(test)]
mod api_sensitive_tests {
    use super::sensitive_paths;

    #[test]
    fn filled_in_sensitive_fields_are_found_at_any_depth() {
        let doc: serde_json::Value = serde_json::from_str(
            r#"{"user": {"name": "a", "password_hash": "$2b$10$x", "card": {"cardNumber": "4111111111111111", "cvv": "***"}},
                "items": [{"ssn": 123456789}], "password": "", "clientSecret": null}"#,
        )
        .unwrap();
        let mut out = Vec::new();
        sensitive_paths(&doc, "$", &mut out, 10);
        assert_eq!(
            out,
            [
                "$.items[0].ssn",
                "$.user.card.cardNumber",
                "$.user.password_hash"
            ]
        );
        let mut capped = Vec::new();
        sensitive_paths(&doc, "$", &mut capped, 1);
        assert_eq!(capped.len(), 1);
    }
}
