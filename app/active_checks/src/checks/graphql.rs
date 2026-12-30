use std::cell::RefCell;

use super::*;

// ---------------------------------------------------------------- GraphQL

/// A GraphQL response (burp.Zeuo.Ze): a JSON object with "data" or "errors".
pub fn graphql_response(resp: &[u8]) -> Option<serde_json::Map<String, serde_json::Value>> {
    let (_, body) = status_body(resp);
    graphql_response_body(body)
}

/// burp.Zeuo.Za: `data.__schema` with at least one introspection field.
pub fn has_introspection(m: &serde_json::Map<String, serde_json::Value>) -> bool {
    m.get("data")
        .and_then(|d| d.get("__schema"))
        .and_then(|s| s.as_object())
        .is_some_and(|s| {
            [
                "queryType",
                "mutationType",
                "subscriptionType",
                "types",
                "directives",
            ]
            .iter()
            .any(|k| s.contains_key(*k))
        })
}

/// The base request rewritten to send `query` in `style` to the same path.
pub fn graphql_request(cx: &ScanCtx, query: &str, style: GqlStyle) -> Vec<u8> {
    let path = cx.entry.path.split('?').next().unwrap_or("/").to_string();
    graphql_request_to(cx, &path, query, style)
}

/// A request sending `query` in `style` to `path` on the scanned host.
pub fn graphql_request_to(cx: &ScanCtx, path: &str, query: &str, style: GqlStyle) -> Vec<u8> {
    match style {
        GqlStyle::Json => host_request(
            cx,
            "POST",
            path,
            &[("Content-Type", "application/json; charset=utf-8")],
            serde_json::json!({ "query": query }).to_string().as_bytes(),
        ),
        GqlStyle::Get => host_request(
            cx,
            "GET",
            &format!(
                "{path}?query={}",
                crate::scan::insertion::encode_url_param(query)
            ),
            &[],
            b"",
        ),
        GqlStyle::Form => host_request(
            cx,
            "POST",
            path,
            &[("Content-Type", "application/x-www-form-urlencoded")],
            format!("query={}", crate::scan::insertion::encode_url_param(query)).as_bytes(),
        ),
    }
}

/// The existing exchange, when it is GraphQL (query in the request and a
/// GraphQL response), with the query style. `None` too once `issue` is
/// reported at the address: it is one of the server, whichever of its
/// operations shows it.
pub fn graphql_exchange(cx: &ScanCtx, issue: &str) -> Option<GqlStyle> {
    if cx
        .state()
        .openapi_hosts
        .lock()
        .contains(&graphql_key(cx, issue))
    {
        return None;
    }
    let (_, style) = graphql_query(cx.req.as_bytes())?;
    graphql_response(&cx.baseline.raw)?;
    Some(style)
}

/// What `issue` of the GraphQL server at the request's address is filed under.
fn graphql_key(cx: &ScanCtx, issue: &str) -> String {
    let (scheme, _) = origin_of(cx);
    let path = cx.entry.path.split('?').next().unwrap_or("/");
    format!("{issue}|{scheme}://{}:{}{path}", cx.host, cx.port)
}

/// Report an issue of the GraphQL server, once an address.
pub fn report_graphql(cx: &ScanCtx, name: &str, detail: String, ev: Vec<ScanEvidence>) {
    if !(cx.state().openapi_hosts.lock()).insert(graphql_key(cx, name)) {
        return;
    }
    // Zmzr / Zgg2 / Zgck: Low, Certain.
    let mut i = mk("low", name, &cx.entry, detail).with_evidence(ev);
    i.confidence = "Certain".into();
    cx.report(vec![i]);
}

/// GraphQL endpoint discovered, burp.Zmzj (per host): `query{__typename}`
/// sent to each path of Zeuo.Zc as GET, JSON POST and form POST; every
/// path with a GraphQL answer is reported with its successful exchanges
/// (Zb9m.ZA: Information, Certain). Burp's exact variant list (Zmzj.Za)
/// is only known from its decoded literals (GET, POST, the JSON
/// content type).
pub struct GraphqlEndpointDiscovered;

impl RequestCheck for GraphqlEndpointDiscovered {
    fn id(&self) -> &'static str {
        "active.graphql-endpoint-discovered"
    }
    fn issue(&self) -> &'static str {
        "GraphQL endpoint discovered"
    }
    fn scope(&self) -> Scope {
        Scope::Host
    }
    fn run(&self, cx: &ScanCtx) {
        let (scheme, _) = origin_of(cx);
        if cx.stopped()
            || !cx.runs(self.issue())
            || !cx
                .state()
                .openapi_hosts
                .lock()
                .insert(format!("graphql|{scheme}://{}:{}", cx.host, cx.port))
        {
            return;
        }
        for path in GRAPHQL_PATHS {
            let mut ok = Vec::new();
            for style in [GqlStyle::Get, GqlStyle::Json, GqlStyle::Form] {
                if cx.stopped() {
                    return;
                }
                let req = graphql_request_to(cx, path, "query{__typename}", style);
                let Some(resp) = burp_send(cx, &req) else {
                    continue;
                };
                if graphql_response(&resp).is_some() {
                    ok.push(ScanEvidence::new(&req, Some(&resp)));
                }
            }
            if !ok.is_empty() {
                let mut e = cx.entry.clone();
                e.path = path.to_string();
                let mut i = mk(
                    "info",
                    self.issue(),
                    &e,
                    format!(
                        "A GraphQL endpoint was found at <b>{}</b>: it answered a GraphQL query.",
                        util::html_encode(path)
                    ),
                )
                .with_evidence(ok);
                i.confidence = "Certain".into();
                cx.report(vec![i]);
            }
        }
    }
}

/// GraphQL introspection enabled, burp.Zgd9 (per request): the existing
/// response already shows the schema, or the introspection query
/// (burp.Zuj2.ZQ, the standard one) returns `data.__schema`.
pub struct GraphqlIntrospection;

impl RequestCheck for GraphqlIntrospection {
    fn id(&self) -> &'static str {
        "active.graphql-introspection"
    }
    fn issue(&self) -> &'static str {
        "GraphQL introspection enabled"
    }
    fn scope(&self) -> Scope {
        Scope::Request
    }
    fn run(&self, cx: &ScanCtx) {
        if cx.stopped() || !cx.runs(self.issue()) {
            return;
        }
        let Some(style) = graphql_exchange(cx, self.issue()) else {
            return;
        };
        let detail =
            "The GraphQL endpoint answers introspection queries, which disclose its whole schema."
                .to_string();
        if graphql_response(&cx.baseline.raw).is_some_and(|m| has_introspection(&m)) {
            report_graphql(
                cx,
                self.issue(),
                detail,
                vec![ScanEvidence::new(cx.req.as_bytes(), Some(&cx.baseline.raw))],
            );
            return;
        }
        let req = graphql_request(cx, INTROSPECTION_QUERY, style);
        let Some(resp) = burp_send(cx, &req) else {
            return;
        };
        if graphql_response(&resp).is_some_and(|m| has_introspection(&m)) {
            report_graphql(
                cx,
                self.issue(),
                detail,
                vec![ScanEvidence::new(&req, Some(&resp))],
            );
        }
    }
}

/// GraphQL suggestions enabled, burp.Zbop (per request): `query{__type}`
/// answered by a GraphQL response holding "must have a selection of
/// subfields. Did you mean".
pub struct GraphqlSuggestions;

impl RequestCheck for GraphqlSuggestions {
    fn id(&self) -> &'static str {
        "active.graphql-suggestions"
    }
    fn issue(&self) -> &'static str {
        "GraphQL suggestions enabled"
    }
    fn scope(&self) -> Scope {
        Scope::Request
    }
    fn run(&self, cx: &ScanCtx) {
        if cx.stopped() || !cx.runs(self.issue()) {
            return;
        }
        let Some(style) = graphql_exchange(cx, self.issue()) else {
            return;
        };
        let req = graphql_request(cx, "query{__type}", style);
        let Some(resp) = burp_send(cx, &req) else {
            return;
        };
        if graphql_response(&resp).is_some()
            && find_sub(
                status_body(&resp).1,
                b"must have a selection of subfields. Did you mean",
            )
        {
            report_graphql(cx, self.issue(), "The GraphQL endpoint suggests field names in its error messages, which can disclose its schema even with introspection disabled.".into(), vec![ScanEvidence::new(&req, Some(&resp))]);
            return;
        }
        if crate::scan_config::run_extra_checks(&cx.shared)
            && let Some(ev) = graphql_field_suggestion(cx, style)
        {
            report_graphql(cx, self.issue(), "The GraphQL endpoint suggests field names in its error messages: a query naming a field that does not exist was answered with an error proposing a real field (\"Did you mean\"), twice with different random names. Suggestions disclose the schema even with introspection disabled.".into(), ev);
        }
    }
}

/// WebProbe extra for [`GraphqlSuggestions`]: Burp's probe matches
/// graphql-js's wording for a meta field without a selection only. Two
/// random field names that do not exist; each answer must be a GraphQL
/// error proposing a field (`Did you mean "...`) that is not the name sent.
fn graphql_field_suggestion(cx: &ScanCtx, style: GqlStyle) -> Option<Vec<ScanEvidence>> {
    let mut ev = Vec::new();
    for _ in 0..2 {
        if cx.stopped() {
            return None;
        }
        let name = format!("wp{}", rnd_letters(6));
        let req = graphql_request(cx, &format!("query{{{name}}}"), style);
        let resp = burp_send(cx, &req)?;
        let body = String::from_utf8_lossy(status_body(&resp).1).into_owned();
        let suggested = body
            .split("Did you mean")
            .nth(1)
            .and_then(|rest| {
                rest.trim_start_matches([' ', '\\', '"'])
                    .split(['\\', '"', '?', ' '])
                    .next()
            })
            .map(str::to_string)?;
        if graphql_response(&resp).is_none() || suggested.is_empty() || suggested == name {
            return None;
        }
        ev.push(ScanEvidence::new(&req, Some(&resp)));
    }
    Some(ev)
}

/// GraphQL content type not validated, burp.Zx85 (per request): the query
/// sent as a GET parameter (for a POST request) and as a URL-encoded form
/// body; a variant that gets a GraphQL response is confirmed with
/// `query{__typename}` (its answer must carry data.__typename) and the
/// first variant's exchange is reported.
pub struct GraphqlContentType;

impl RequestCheck for GraphqlContentType {
    fn id(&self) -> &'static str {
        "active.graphql-content-type"
    }
    fn issue(&self) -> &'static str {
        "GraphQL content type not validated"
    }
    fn scope(&self) -> Scope {
        Scope::Request
    }
    fn run(&self, cx: &ScanCtx) {
        if cx.stopped() || !cx.runs(self.issue()) {
            return;
        }
        let Some(_) = graphql_exchange(cx, self.issue()) else {
            return;
        };
        let Some((query, style)) = graphql_query(cx.req.as_bytes()) else {
            return;
        };
        let post = util::parse_http(cx.req.as_bytes())
            .method
            .eq_ignore_ascii_case("POST");
        let mut styles = Vec::new();
        if post && style != GqlStyle::Get {
            styles.push(GqlStyle::Get);
        }
        if style != GqlStyle::Form {
            styles.push(GqlStyle::Form);
        }
        for s in styles {
            if cx.stopped() {
                return;
            }
            let req = graphql_request(cx, &query, s);
            let Some(resp) = burp_send(cx, &req) else {
                continue;
            };
            if graphql_response(&resp).is_none() {
                continue;
            }
            let confirm = graphql_request(cx, "query{__typename}", s);
            let Some(cr) = burp_send(cx, &confirm) else {
                continue;
            };
            if graphql_response(&cr)
                .is_some_and(|m| m.get("data").and_then(|d| d.get("__typename")).is_some())
            {
                let how = if s == GqlStyle::Get {
                    "as a GET request with the query in the URL"
                } else {
                    "as a POST request with a URL-encoded body (application/x-www-form-urlencoded)"
                };
                report_graphql(
                    cx,
                    self.issue(),
                    format!(
                        "The GraphQL endpoint also accepted the query sent {how}, so it does not validate the request's content type; this can make cross-site request forgery possible."
                    ),
                    vec![ScanEvidence::new(&req, Some(&resp))],
                );
                return;
            }
        }
    }
}

/// The request without header `name` (any case).
pub fn without_header(raw: &[u8], name: &str) -> Vec<u8> {
    let Some(end) = util::find_head_end(raw) else {
        return raw.to_vec();
    };
    let head = String::from_utf8_lossy(&raw[..end]);
    let mut out = String::new();
    for (i, line) in head.split("\r\n").enumerate() {
        if i > 0
            && line
                .split_once(':')
                .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case(name))
        {
            continue;
        }
        if line.is_empty() {
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    let mut v = out.into_bytes();
    v.extend_from_slice(&raw[end..]);
    v
}

/// Spoofable client IP address, response-diffing half of Burp's check
/// (burp.Zxlc over Zxld / Zmaq, APR_XForwardedDependentResponse, per
/// request): the request without X-Forwarded-For and the request with
/// `X-Forwarded-For: 127.0.0.1` are sent alternately for the accuracy's
/// rounds; reported when their responses stay distinguishable (the base
/// response counts with the "without" side). Zf9t.ZV: Information, Firm,
/// no detail text, one issue per path (all observed on Burp 52685). The
/// Collaborator half (burp.Zc7h, Zwv9 text) is not ported.
pub struct SpoofableClientIp;

impl RequestCheck for SpoofableClientIp {
    fn id(&self) -> &'static str {
        "active.spoofable-client-ip"
    }
    fn issue(&self) -> &'static str {
        "Spoofable client IP address"
    }
    fn scope(&self) -> Scope {
        Scope::Request
    }
    fn run(&self, cx: &ScanCtx) {
        if cx.stopped() || !cx.runs(self.issue()) || cx.baseline.raw.is_empty() {
            return;
        }
        let without = without_header(cx.req.as_bytes(), "X-Forwarded-For");
        let with =
            webprobe_support::util::replace_or_add_header(&without, "X-Forwarded-For", "127.0.0.1");
        let fp = webprobe_variations::fingerprint;
        let (Some(a0), Some(b0)) = (burp_send(cx, &without), burp_send(cx, &with)) else {
            return;
        };
        let mut c = webprobe_variations::Comparator::new(&fp(&a0), &fp(&b0));
        c.add_a(&fp(&cx.baseline.raw));
        if !c.distinguishable() {
            return;
        }
        let (mut last_a, mut last_b) = (a0, b0);
        for _ in 1..cx.settings.accuracy.rounds() {
            if cx.stopped() {
                return;
            }
            let (Some(a), Some(b)) = (burp_send(cx, &without), burp_send(cx, &with)) else {
                return;
            };
            c.add_a(&fp(&a));
            c.add_b(&fp(&b));
            if !c.distinguishable() {
                return;
            }
            (last_a, last_b) = (a, b);
        }
        // #2183: a page that lists the request's headers changes with any of
        // them, and uses none. The same value in a header nobody knows has
        // to leave the page as it was.
        let unknown = format!("X-{}", random_alnum(12));
        let control =
            webprobe_support::util::replace_or_add_header(&without, &unknown, "127.0.0.1");
        let mut other: Option<webprobe_variations::Comparator> = None;
        for _ in 0..cx.settings.accuracy.rounds() {
            if cx.stopped() {
                return;
            }
            let (Some(a), Some(b)) = (burp_send(cx, &without), burp_send(cx, &control)) else {
                return;
            };
            let other = other
                .get_or_insert_with(|| webprobe_variations::Comparator::new(&fp(&last_a), &fp(&b)));
            other.add_a(&fp(&a));
            other.add_b(&fp(&b));
        }
        if other.is_some_and(|other| other.distinguishable()) {
            return;
        }
        // Burp runs the check on every request but keeps one issue per
        // path: two requests to /search with different queries give one
        // issue (Burp 52685, qa/burp-captures-2026-12-11/spoofable-ip/).
        let (scheme, _) = origin_of(cx);
        let path = cx
            .req
            .split(' ')
            .nth(1)
            .unwrap_or("/")
            .split('?')
            .next()
            .unwrap_or("/");
        let key = format!("spoof-ip|{scheme}://{}:{}{path}", cx.host, cx.port);
        if !cx.state().openapi_hosts.lock().insert(key) {
            return;
        }
        // Burp gives this variant no detail text (`AuditIssue.detail()` is
        // null) and rates it Firm when the responses stay distinguishable.
        let mut i = mk("info", self.issue(), &cx.entry, String::new()).with_evidence(vec![
            ScanEvidence::new(&without, Some(&last_a)),
            ScanEvidence::new(&with, Some(&last_b)),
        ]);
        i.confidence = "Firm".into();
        cx.report(vec![i]);
    }
}

/// Remove `authorization`, `cookie` and `x-*` headers — except
/// `x-requested-with` — from a raw request (burp.Zii_.java:25-64),
/// returning the rewritten request and the names removed.
/// Bare-LF headers are not stripped; this helper expects CRLF.
pub(super) fn strip_auth_headers(raw: &[u8]) -> (Vec<u8>, Vec<String>) {
    let Some(end) = util::find_head_end(raw) else {
        return (raw.to_vec(), Vec::new());
    };
    let head = String::from_utf8_lossy(&raw[..end]);
    let mut out = String::new();
    let mut removed = Vec::new();
    for (i, line) in head.split("\r\n").enumerate() {
        if line.is_empty() {
            continue;
        }
        if i > 0
            && let Some((k, _)) = line.split_once(':')
        {
            let k = k.trim();
            let drop = k.eq_ignore_ascii_case("authorization")
                || k.eq_ignore_ascii_case("cookie")
                || (k.get(..2).is_some_and(|p| p.eq_ignore_ascii_case("x-"))
                    && !k.eq_ignore_ascii_case("x-requested-with"));
            if drop {
                removed.push(k.to_string());
                continue;
            }
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    let mut v = out.into_bytes();
    v.extend_from_slice(&raw[end..]);
    (v, removed)
}

/// Total JSON nodes in a body (0 when the body is not JSON): Burp's
/// equivalence metric counts parsed nodes either way (Zcxn.java:74-92).
fn json_node_count(body: &[u8]) -> i64 {
    fn count(v: &serde_json::Value) -> i64 {
        1 + match v {
            serde_json::Value::Array(a) => a.iter().map(count).sum(),
            serde_json::Value::Object(m) => m.values().map(count).sum(),
            _ => 0,
        }
    }
    serde_json::from_slice::<serde_json::Value>(body)
        .map(|v| count(&v))
        .unwrap_or(0)
}

/// The text of the first <title> element, trimmed ("" when none).
fn page_title(body: &[u8]) -> String {
    let text = String::from_utf8_lossy(body);
    let lower = text.to_lowercase();
    let Some(s) = lower.find("<title") else {
        return String::new();
    };
    let Some(gt) = lower[s..].find('>') else {
        return String::new();
    };
    let start = s + gt + 1;
    let Some(e) = lower[start..].find("</title") else {
        return String::new();
    };
    text[start..start + e].trim().to_string()
}

/// Burp's broken-access-control equivalence (Zcxn.java:74-92,117-123):
/// same status, same JSON node count, and — for an HTML reference — the
/// same page title, otherwise the same line count.
fn bac_equivalent(reference: &[u8], candidate: &[u8]) -> bool {
    let pa = util::parse_http(reference);
    let pb = util::parse_http(candidate);
    let status_a = pa.first.split_whitespace().nth(1).unwrap_or("");
    let status_b = pb.first.split_whitespace().nth(1).unwrap_or("");
    if status_a != status_b {
        return false;
    }
    let body_a = &reference[pa.head_len.min(reference.len())..];
    let body_b = &candidate[pb.head_len.min(candidate.len())..];
    if json_node_count(body_a) != json_node_count(body_b) {
        return false;
    }
    let html = util::get_header(&pa.headers, "Content-Type")
        .unwrap_or_default()
        .to_ascii_lowercase()
        .contains("html");
    if html {
        page_title(body_a) == page_title(body_b)
    } else {
        body_a.iter().filter(|b| **b == b'\n').count()
            == body_b.iter().filter(|b| **b == b'\n').count()
    }
}

/// Broken access control, the established core of burp.Zcxn
/// (APR_BrokenAccessControl, in-session per request, KB 00100850):
/// the request with a fresh random URL parameter, and the same request
/// with authorization/cookie/x-* headers removed (x-requested-with kept,
/// Zii_.java:25-64), are sent for eight rounds; reported when every
/// round's responses stay equivalent — removing the session changed
/// nothing. Zr0k.java:20-59 builds the issue with both exchanges.
/// Information (KB); confidence not established: Tentative here.
/// Guards WebProbe adds because Burp's own preconditions are stripped:
/// the base response must be 2xx (a request the session already fails
/// proves nothing) and some header must actually be removed.
/// Not established and omitted: the accepted content-type set ZP, the
/// minimize-false-negatives / false-positive-reduction configuration
/// gating, and the Zbwz browser/session verdicts.
pub struct BrokenAccessControl;

impl RequestCheck for BrokenAccessControl {
    fn id(&self) -> &'static str {
        "active.broken-access-control"
    }
    fn issue(&self) -> &'static str {
        "Broken access control"
    }
    fn scope(&self) -> Scope {
        Scope::Request
    }
    fn run(&self, cx: &ScanCtx) {
        if cx.stopped() || !cx.runs(self.issue()) || cx.baseline.raw.is_empty() {
            return;
        }
        // Replay GET only. HEAD has no body for equivalence checks, and
        // POST or other methods could repeat application side effects.
        let method = cx.req.split_whitespace().next().unwrap_or("");
        if !method.eq_ignore_ascii_case("GET") {
            return;
        }
        // Burp runs this check on in-session requests only. A request with
        // no Authorization header and no session-like cookie (a language
        // preference, a dismissed banner, a forwarding header) has no
        // session to remove, and removing what it has proves nothing.
        if !carries_session(&cx.req) {
            return;
        }
        let base = util::parse_http(&cx.baseline.raw);
        let status: u16 = base
            .first
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        if !(200..300).contains(&status) || is_public(&cx.baseline.raw, &base) {
            return;
        }
        let mut pair = None;
        let mut removed_names = Vec::new();
        for round in 0..8 {
            if cx.stopped() {
                return;
            }
            let marker = rnd_letters(8);
            let full = super::cache::with_query_param(cx.req.as_bytes(), &marker, &marker);
            let (stripped, removed) = strip_auth_headers(&full);
            if removed.is_empty() {
                return;
            }
            let (Some(a), Some(b)) = (burp_send(cx, &full), burp_send(cx, &stripped)) else {
                return;
            };
            if !bac_equivalent(&a, &b) {
                return;
            }
            if round == 0 {
                pair = Some((full, stripped, a, b));
                removed_names = removed;
            }
        }
        let Some((full, stripped, a, b)) = pair else {
            return;
        };
        let mut i = mk(
            "info",
            self.issue(),
            &cx.entry,
            format!("The application appears not to enforce access control on this request.<br><br>Removing the session material (<b>{}</b>) left the response equivalent to the authenticated response over eight rounds (status, page title / line count and JSON structure), so the resource appears to be reachable without authentication.", removed_names.join(", ")),
        )
        .with_evidence(vec![ScanEvidence::new(&full, Some(&a)), ScanEvidence::new(&stripped, Some(&b))]);
        i.confidence = "Tentative".into();
        cx.report(vec![i]);
    }
}

/// Whether an answer is meant for everybody: a file the pages load, or a page
/// that asks for a password.
pub(super) fn is_public(raw: &[u8], parts: &util::HttpParts) -> bool {
    let ct = util::get_header(&parts.headers, "Content-Type").unwrap_or_default();
    let body = String::from_utf8_lossy(&raw[parts.head_len.min(raw.len())..]).to_ascii_lowercase();
    !crate::scan::is_content(&ct)
        || ["type=\"password\"", "type='password'", "type=password"]
            .iter()
            .any(|field| body.contains(field))
}

/// Whether a request carries session material: an Authorization header or
/// a cookie whose name looks like a session's.
fn carries_session(req: &str) -> bool {
    let head = req.split("\r\n\r\n").next().unwrap_or("");
    head.split("\r\n").skip(1).any(|l| {
        l.split_once(':')
            .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("authorization"))
    }) || super::access_checks::request_cookies(req)
        .iter()
        .any(|(name, _)| super::access_checks::session_cookie(name))
}

/// burp.Zxly.java:34-45: does this User-Agent look mobile?
pub fn ua_looks_mobile(ua: &str) -> bool {
    let ua = ua.to_ascii_lowercase();
    [
        "iphone",
        "android",
        "blackberry",
        "htc",
        "symbian",
        "nokia",
        "samsung",
        "mot",
        "sonyericsson",
    ]
    .iter()
    .any(|t| ua.contains(t))
}

/// burp.Zxly.java:29-46: the swapped User-Agent - a desktop request gets the
/// iPhone string, a mobile request the IE9 string.
pub fn ua_variant(existing: Option<&str>) -> &'static str {
    match existing {
        Some(ua) if ua_looks_mobile(ua) => {
            "Mozilla/5.0 (compatible; MSIE 9.0; Windows NT 6.1; Win64; x64; Trident/5.0)"
        }
        _ => {
            "Mozilla/5.0 (iPhone; CPU iPhone OS 5_1 like Mac OS X) AppleWebKit/534.46 (KHTML, like Gecko) Version/5.1 Mobile/9B176 Safari/7534.48.3"
        }
    }
}

/// Referer-dependent and User agent-dependent response (per request),
/// burp.Zxlg / burp.Zxly over the shared burp.Zxld/Zmaq comparison, the
/// same shape as `SpoofableClientIp`: the request with the header swapped
/// must stay distinguishable from the base request for the accuracy's
/// rounds (4/6/10 - Zxld's counts). burp.Zg4d's removal variant is the
/// base request itself when the header is absent. Bounded: two sends per
/// round, no other traffic.
pub struct HeaderDependent {
    pub user_agent: bool,
}

impl RequestCheck for HeaderDependent {
    fn id(&self) -> &'static str {
        if self.user_agent {
            "active.user-agent-dependent-response"
        } else {
            "active.referer-dependent-response"
        }
    }
    fn issue(&self) -> &'static str {
        if self.user_agent {
            "User agent-dependent response"
        } else {
            "Referer-dependent response"
        }
    }
    fn scope(&self) -> Scope {
        Scope::Request
    }
    fn run(&self, cx: &ScanCtx) {
        if cx.stopped() || !cx.runs(self.issue()) || cx.baseline.raw.is_empty() {
            return;
        }
        let (header, swapped) = if self.user_agent {
            let existing = util::get_header(&cx.parts.headers, "User-Agent");
            ("User-Agent", ua_variant(existing.as_deref()).to_string())
        } else {
            // burp.Zxlg's static replacement (field Zx, read from the
            // loaded class of build 51467): "http://", ten random a-z0-9
            // characters and ".com/", made once per process. No real site
            // is named in a request the scanner sends.
            static FOREIGN: std::sync::OnceLock<String> = std::sync::OnceLock::new();
            (
                "Referer",
                FOREIGN
                    .get_or_init(|| format!("http://{}.com/", active_checks::rnd_id(10)))
                    .clone(),
            )
        };
        let base = cx.req.as_bytes().to_vec();
        let changed = webprobe_support::util::replace_or_add_header(&base, header, &swapped);
        let fp = webprobe_variations::fingerprint;
        let (Some(a0), Some(b0)) = (burp_send(cx, &base), burp_send(cx, &changed)) else {
            return;
        };
        let mut c = webprobe_variations::Comparator::new(&fp(&a0), &fp(&b0));
        c.add_a(&fp(&cx.baseline.raw));
        if !c.distinguishable() {
            return;
        }
        let (mut last_a, mut last_b) = (a0, b0);
        for _ in 1..cx.settings.accuracy.rounds() {
            if cx.stopped() {
                return;
            }
            let (Some(a), Some(b)) = (burp_send(cx, &base), burp_send(cx, &changed)) else {
                return;
            };
            c.add_a(&fp(&a));
            c.add_b(&fp(&b));
            if !c.distinguishable() {
                return;
            }
            (last_a, last_b) = (a, b);
        }
        let mut i = mk(
            "info",
            self.issue(),
            &cx.entry,
            format!("The response changed consistently when the header <b>{header}</b> was swapped for <b>{swapped}</b> (attributes: {:?}).", c.attributes()),
        )
        .with_evidence(vec![
            ScanEvidence::new(&base, Some(&last_a)),
            ScanEvidence::new(&changed, Some(&last_b)),
        ]);
        i.confidence = "Tentative".into();
        cx.report(vec![i]);
    }
}

/// The backup-file names Burp tries for a file name (`stem` + `ext`, the
/// extension with its dot), from the decoded literals of its four
/// mutation families: burp.Zxc6 (prefixes), Zxfn (suffixes before the
/// extension), Zsro (JSP extension swaps) and Zem7 / Zu7n ("~" appended).
/// Spaces are sent as %20, as Burp's literals have them. Burp's generic
/// extension list (Zebr.ZD) is stripped and not included.
///
/// The same position is the same mutation for any stem.
pub fn backup_names(stem: &str, ext: &str) -> Vec<String> {
    if ext.is_empty() {
        return route_backups(stem);
    }
    let mut out = Vec::new();
    for p in [
        "bak_",
        "backup_",
        "old_",
        "Copy%20of%20",
        "Copy%20(2)%20of%20",
        "Copy%20of%20Copy%20of%20",
    ] {
        out.push(format!("{p}{stem}{ext}"));
    }
    for sfx in [
        "_bak",
        "_backup",
        "_old",
        "%20(copy)",
        "%20(2nd%20copy)",
        "%20(3rd%20copy)",
        "%20(4th%20copy)",
        "%20(third%20copy)",
        "%20(fourth%20copy)",
        "%20(another%20copy)",
        "%20-%20Copy",
        "%20-%20Copy%20(2)",
        "%20-%20Copy%20-%20Copy",
    ] {
        out.push(format!("{stem}{sfx}{ext}"));
    }
    if ext.eq_ignore_ascii_case(".jsp") {
        for x in [".jspa", ".jspx", ".jspf"] {
            out.push(format!("{stem}{x}"));
        }
    }
    // burp.Zem7 (APU_BackupFilesAppendExtension): the whole file name with
    // something appended. Zem7.Zm is burp.Zu7n, the archive extensions of
    // Zebr.ZD and "~"; for a file (not a directory) Zebr.Zg follows. Both
    // lists were read from the loaded class of build 51467. Zebr.Zg's last
    // entry, burp.Zg1z "1" with the follow-up "2", is not included: what
    // Burp does with the follow-up was not traced.
    const ARCHIVES: [&str; 20] = [
        ".7z",
        ".ar",
        ".bz2",
        ".cbz",
        ".exe",
        ".gz",
        ".jar",
        ".lzma",
        ".tar",
        ".tar.7z",
        ".tar.bz2",
        ".tar.gz",
        ".tar.lzma",
        ".tar.xz",
        ".xz",
        ".zip",
        ".rar",
        ".wim",
        ".war",
        ".ear",
    ];
    const BACKUPS: [&str; 12] = [
        ".old", ".bak", ".bac", ".backup", ".1", ".a", "_old", "old", "_bak", "bak", "_backup",
        "inc",
    ];
    for sfx in ARCHIVES.iter().chain(["~"].iter()).chain(BACKUPS.iter()) {
        out.push(format!("{stem}{ext}{sfx}"));
    }
    out
}

/// Each backup name of `stem` with the same mutation of `control_stem`
/// beside it (Burp's control is the same mutation of a random name).
pub fn backup_pairs(stem: &str, control_stem: &str, ext: &str) -> Vec<(String, String)> {
    backup_names(stem, ext)
        .into_iter()
        .zip(backup_names(control_stem, ext))
        .collect()
}

/// The names tried where the path has no file extension (#2199): most such
/// paths are routes and not files, so only the likeliest copies are asked for.
fn route_backups(name: &str) -> Vec<String> {
    [
        ("Copy%20of%20", ""),
        ("", "%20(copy)"),
        ("", "%20-%20Copy"),
        ("", ".bak"),
        ("", ".old"),
        ("", "~"),
        ("", ".zip"),
        ("", ".tar.gz"),
    ]
    .map(|(before, after)| format!("{before}{name}{after}"))
    .into()
}

/// Backup file (burp.Zbdu over Zem7 / Zsro / Zxc6 / Zxfn, per URL): each
/// backup name of the request's file is requested next to it; a candidate
/// answered below 400 is compared with the same mutation of a random name
/// (Burp's control), twice; reported when the two stay distinguishable.
/// Zebr.ZW: Information, Certain; both exchanges as evidence. Burp's
/// detail text was not recovered.
pub struct BackupFile;

impl RequestCheck for BackupFile {
    fn id(&self) -> &'static str {
        "active.backup-file"
    }
    fn issue(&self) -> &'static str {
        "Backup file"
    }
    fn scope(&self) -> Scope {
        Scope::Request
    }
    fn run(&self, cx: &ScanCtx) {
        if cx.stopped() || !cx.runs(self.issue()) {
            return;
        }
        let path = cx.entry.path.split('?').next().unwrap_or("/").to_string();
        let Some(slash) = path.rfind('/') else { return };
        let (dir, file) = (&path[..slash + 1], &path[slash + 1..]);
        if file.is_empty()
            || !cx
                .state()
                .openapi_hosts
                .lock()
                .insert(format!("backup|{}:{}{path}", cx.host, cx.port))
        {
            return;
        }
        let (stem, ext) = match file.rfind('.') {
            Some(d) if d > 0 => (&file[..d], &file[d..]),
            _ => (file, ""),
        };
        let random = rnd_letters(10);
        let fp = webprobe_variations::fingerprint;
        // One random name in the same directory, fetched the first time a
        // candidate answers below 400. A candidate that cannot be told
        // from it is the server's answer for any name (a catch-all page),
        // so its own control is not sent: it could not be distinguishable
        // from that either. Saves one request per name on such servers
        // (RV-20: BurpSy answers every path with one page, and the
        // per-name controls were about half of the 94 requests per item).
        let generic_name = format!("{}{ext}", rnd_letters(12));
        let mut generic: Option<Option<Vec<u8>>> = None;
        for (name, control_name) in backup_pairs(stem, &random, ext) {
            if cx.stopped() {
                return;
            }
            let req = host_request(cx, "GET", &format!("{dir}{name}"), &[], b"");
            let Some(resp) = burp_send(cx, &req) else {
                continue;
            };
            if status_body(&resp).0 >= 400 {
                continue;
            }
            let generic = generic.get_or_insert_with(|| {
                burp_send(
                    cx,
                    &host_request(cx, "GET", &format!("{dir}{generic_name}"), &[], b""),
                )
            });
            // A server echoes the name as it decoded it ("Copy of x" for
            // `Copy%20of%20x`); the decoded name also covers its encodings.
            let echo_of = |n: &str| util::url_decode(n);
            if let Some(g) = generic.as_deref()
                && !webprobe_variations::Comparator::new(
                    &fp(&strip_reflection(&resp, &echo_of(&name))),
                    &fp(&strip_reflection(g, &echo_of(&generic_name))),
                )
                .distinguishable()
            {
                continue;
            }
            let control = host_request(cx, "GET", &format!("{dir}{control_name}"), &[], b"");
            let Some(cresp) = burp_send(cx, &control) else {
                continue;
            };
            // A server that prints the requested path answers every name
            // differently; compare with each name's own echo removed.
            let own = |r: &[u8]| fp(&strip_reflection(r, &echo_of(&name)));
            let ctl = |r: &[u8]| fp(&strip_reflection(r, &echo_of(&control_name)));
            let mut c = webprobe_variations::Comparator::new(&own(&resp), &ctl(&cresp));
            if !c.distinguishable() {
                continue;
            }
            let (Some(again), Some(cagain)) = (burp_send(cx, &req), burp_send(cx, &control)) else {
                continue;
            };
            c.add_a(&own(&again));
            c.add_b(&ctl(&cagain));
            if !c.distinguishable() {
                continue;
            }
            // A single-page application answers an unrouted path with its
            // home page while the control name hits a route that refuses
            // it: the candidate is the site's home page, not a file. Both are
            // stripped, which also decodes the `&amp;` of an address in them.
            if let Some(home) = burp_send(cx, &host_request(cx, "GET", "/", &[], b""))
                && !webprobe_variations::Comparator::new(&own(&resp), &own(&home)).distinguishable()
            {
                continue;
            }
            // Reported on the file that was audited, as Burp does (build
            // 52685 against a file with a .bak copy); the detail names the copy.
            let mut i = mk("info", self.issue(), &cx.entry, format!("A backup copy of <b>{}</b> appears to be available at <b>{}</b>: it answered differently from a request for a random name changed in the same way ({}), which is not checked to be missing.", util::html_encode(file), util::html_encode(&format!("{dir}{name}")), util::html_encode(&control_name)))
                .with_evidence(vec![ScanEvidence::new(&req, Some(&resp)), ScanEvidence::new(&control, Some(&cresp))]);
            i.confidence = "Certain".into();
            cx.report(vec![i]);
            return;
        }
    }
}

/// WebProbe's own reflected-DOM canary (Burp finds DOM issues by analysing
/// JavaScript, which is not this): a plain canary reflected unencoded into
/// script data or an attribute value of an HTML response. Also seeds the
/// stored-echo markers. A WebProbe extra check, off by default.
pub struct LightProbes;

impl PointCheck for LightProbes {
    fn id(&self) -> &'static str {
        "active.light-probes"
    }
    fn issue(&self) -> &'static str {
        "Active probe: DOM-based cross-site scripting (reflected)"
    }
    /// WebProbe's own probe (no Burp class): every kind; not a server-side check.
    fn applies_to(&self, ip: &InsertionPoint) -> bool {
        match &ip.kind {
            IpKind::Query
            | IpKind::Body
            | IpKind::Json(_)
            | IpKind::GraphqlArg { .. }
            | IpKind::Multipart { .. }
            | IpKind::MultipartFilename { .. }
            | IpKind::Cookie
            | IpKind::Header
            | IpKind::PathFolder(_)
            | IpKind::PathFilename(_)
            | IpKind::EntireBody
            | IpKind::XmlParam { .. }
            | IpKind::XmlTag { .. }
            | IpKind::XmlAttr { .. }
            | IpKind::ParamName(_)
            | IpKind::Base64 { .. }
            | IpKind::Extension(_) => true,
        }
    }
    fn server_side(&self) -> bool {
        false
    }
    fn run(&self, cx: &ScanCtx, st: &mut ScanState, pt: &mut PointRun) {
        let ip = pt.ip;
        if cx.stopped() {
            return;
        }
        // A value of its own: a page that shows what another page stored
        // must not look like this parameter's.
        let dom_canary = format!("wb{}dom", random_alnum(6));
        st.stored_markers.push(StoredMarker {
            parameter: ip.name.clone(),
            point: ip.describe_short(false),
            marker: dom_canary.clone(),
        });
        let new_req = inject_payload(&cx.req, ip, &format!("{}{dom_canary}", ip.value));
        if let Some(resp) = cx.send(new_req.as_bytes()) {
            let rp = util::parse_http(&resp);
            let body = String::from_utf8_lossy(&resp[rp.head_len.min(resp.len())..]);
            let ct = util::get_header(&rp.headers, "Content-Type").unwrap_or_default();
            pt.in_script_or_attribute = ct.to_ascii_lowercase().contains("html")
                && is_reflected_dom_hit(&body, &dom_canary);
            if pt.in_script_or_attribute {
                // [`ReflectedXss`] looks into it, if it runs here.
                let config = crate::scan_config::run_config(&cx.shared).lock().clone();
                if !check_applies(&ReflectedXss, ip, &config)
                    || !cx.runs_check(ReflectedXss.id(), ReflectedXss.issue())
                {
                    breakout_probe(cx, ip);
                }
            }
        }
        cx.progress();
        cx.pace(50);
    }
}

/// A canary of letters came back in a script or an attribute, and no payload
/// of [`ReflectedXss`] did. That alone says nothing about encoding: report
/// only if the value can get out.
fn breakout_probe(cx: &ScanCtx, ip: &InsertionPoint) {
    if cx.stopped() {
        return;
    }
    let canary = format!("wb{}dom", random_alnum(6));
    let new_req = inject_payload(&cx.req, ip, &format!("{}{canary}\"'<x", ip.value));
    let Some(resp) = cx.send(new_req.as_bytes()) else {
        return;
    };
    let rp = util::parse_http(&resp);
    let body = String::from_utf8_lossy(&resp[rp.head_len.min(resp.len())..]);
    let ct = util::get_header(&rp.headers, "Content-Type").unwrap_or_default();
    if !ct.to_ascii_lowercase().contains("html") || !crate::scan::leaves_its_context(&body, &canary)
    {
        return;
    }
    cx.report(vec![mk(
        "high",
        &format!("Active probe: DOM-based cross-site scripting (reflected) via parameter {}", ip.name),
        &cx.entry,
        format!("Canary {canary} is reflected into script data or an attribute value with the quote that ends it not encoded, a context DOM sinks can reach."),
    )
    .with_evidence(vec![ScanEvidence::new(new_req.as_bytes(), Some(&resp[..]))])]);
}

/// Whether `resp` (lower-cased) shows `local` behind the `bcc:` it was sent
/// with, as sent or percent-encoded.
pub(super) fn echoes_the_header(resp: &str, local: &str) -> bool {
    let plain = resp
        .replace("%3a", ":")
        .replace("%20", " ")
        .replace('+', " ");
    plain
        .match_indices(local)
        .any(|(at, _)| plain[..at].trim_end().ends_with("bcc:"))
}

/// OS command injection, Burp's Collaborator flow (burp.Zc99 payloads,
/// burp.Zfw7 verdict). Each `nslookup -q=cname` payload carries its own
/// Collaborator id; a DNS CNAME lookup of that id (burp.Zing.ZR) raises "OS
/// command injection", high and firm (burp.Zwvy.ZR: Zrh confidence 2,
/// severity 4). Burp's other flow (burp.Zxom, `ping` delays) is timing-based and
/// runs as [`OsCommandTimeInjection`]. Runs only when the scan has Collaborator ids.
pub struct OsCommandInjection;

impl PointCheck for OsCommandInjection {
    fn id(&self) -> &'static str {
        "active.os-command-injection"
    }
    fn issue(&self) -> &'static str {
        "OS command injection"
    }
    /// burp.Zx8l.Zh: never on added parameter names (Zxt3.ZD), nor on a value `true` / `false` (any case). Server-side.
    fn applies_to(&self, ip: &InsertionPoint) -> bool {
        match &ip.kind {
            IpKind::ParamName(_) => false,
            IpKind::Query
            | IpKind::Body
            | IpKind::Json(_)
            | IpKind::GraphqlArg { .. }
            | IpKind::Multipart { .. }
            | IpKind::MultipartFilename { .. }
            | IpKind::Cookie
            | IpKind::Header
            | IpKind::PathFolder(_)
            | IpKind::PathFilename(_)
            | IpKind::EntireBody
            | IpKind::XmlParam { .. }
            | IpKind::XmlTag { .. }
            | IpKind::XmlAttr { .. }
            | IpKind::Base64 { .. }
            | IpKind::Extension(_) => !is_bool_word(&ip.decoded_value()),
        }
    }
    fn server_side(&self) -> bool {
        true
    }
    fn run(&self, cx: &ScanCtx, st: &mut ScanState, pt: &mut PointRun) {
        let (idx, ip) = (pt.idx, pt.ip);
        // WebProbe's own payloads, not Burp's Collaborator nslookup below.
        // They run only with "WebProbe extra checks" on. A command whose
        // output comes back needs no Collaborator and no timing.
        if crate::scan_config::run_extra_checks(&cx.shared)
            && let Some((payload, new_req, resp)) = os_cmd_output_hit(&ip.value, |value| {
                if cx.stopped() {
                    return None;
                }
                let new_req = inject_payload(&cx.req, ip, value);
                let resp = cx.send(new_req.as_bytes())?;
                Some((new_req.into_bytes(), resp))
            })
        {
            cx.report(vec![
                mk_point(
                    "OS command injection",
                    "high",
                    "Certain",
                    &cx.entry,
                    ip,
                    format!(
                        "The payload {payload} was submitted in the {}. The response contains the output of the injected command: two strings the payload keeps apart were joined, which only a shell running it does.",
                        ip.describe()
                    ),
                )
                .with_evidence(vec![ScanEvidence::new(&new_req, Some(&resp))]),
            ]);
            pt.cmd_reported = true;
            cx.progress();
            return;
        }
        let mut ids = std::collections::HashMap::new();
        let payloads = active_checks::os_cmd_payloads(cx.settings.speed, |slot| {
            let (_, token, domain) = oob_slot(&cx.oob, idx, &ip.name, slot, &mut st.oob_used)?;
            ids.insert(slot.to_string(), token.clone());
            Some(domain.clone())
        });
        for (slot, payload, append) in payloads {
            if cx.stopped() {
                break;
            }
            let value = if append {
                format!("{}{payload}", ip.value)
            } else {
                payload.clone()
            };
            let new_req = inject_payload(&cx.req, ip, &value);
            // Through the scan's own sender: it honours pause and the
            // resource pool, as every other check does.
            let resp = cx.send(new_req.as_bytes());
            let token = ids[slot].clone();
            let issue = mk_point(
                "OS command injection",
                "high",
                "Firm",
                &cx.entry,
                ip,
                format!(
                    "The payload {payload} was {} the {}. The application performed a DNS lookup of type CNAME for the Collaborator id {token}, indicating that the injected command was executed.",
                    if append { "appended to" } else { "submitted as" },
                    ip.describe()
                ),
            )
            .with_evidence(vec![ScanEvidence::new(new_req.as_bytes(), resp.as_deref())]);
            // burp.Zez7.Ze (NSLOOKUP_PAYLOAD) wording for an External service
            // interaction this id may raise instead (burp.Zfw7.Zr).
            let delivery = webprobe_collab::oob::delivery_sentence(
                "The nslookup shell command",
                &payload,
                &ip.describe_short(true),
                ". This payload is designed to trigger a CNAME DNS lookup if the application is vulnerable to OS command injection.",
            );
            cx.shared
                .oob
                .register_delivered(token, Some("CNAME"), issue, delivery);
            cx.progress();
            cx.pace(50);
        }
        // Burp's echo flow (burp.Zx8l.ZO, OS_CMD_ECHO_BASED), after the
        // Collaborator payloads as in Zx8l.Zw. It needs no Collaborator and
        // no timing. Speed as Zx8l.ZW picks it: the scan's, but fast on a
        // path folder and on the User-Agent and Referer headers unless the
        // scan is thorough.
        let scan_speed = cx.settings.speed;
        let light = matches!(ip.kind, IpKind::PathFolder(_))
            || (matches!(ip.kind, IpKind::Header)
                && (ip.name.eq_ignore_ascii_case("user-agent")
                    || ip.name.eq_ignore_ascii_case("referer")));
        let speed = if light && scan_speed != crate::scan::ScanSpeed::Thorough {
            crate::scan::ScanSpeed::Fast
        } else {
            scan_speed
        };
        let mut shown: Option<(Vec<u8>, Vec<u8>)> = None;
        let hit = active_checks::run_os_cmd_echo_check(speed, &ip.value, |value| {
            if cx.stopped() {
                return None;
            }
            let new_req = inject_payload(&cx.req, ip, value);
            let resp = cx.send(new_req.as_bytes())?;
            shown = Some((new_req.into_bytes(), resp.clone()));
            cx.progress();
            Some(resp)
        });
        if let (Some(hit), Some((new_req, resp))) = (hit, shown) {
            cx.report(vec![
                mk_point(
                    "OS command injection",
                    "high",
                    "Firm",
                    &cx.entry,
                    ip,
                    format!(
                        "The payload {} was appended to the {}. The response contains {}, the output of the injected echo command, and not the command itself.",
                        hit.payload,
                        ip.describe(),
                        hit.tokens
                    ),
                )
                .with_evidence(vec![ScanEvidence::new(&new_req, Some(&resp))]),
            ]);
            pt.cmd_reported = true;
        }
    }
}

/// Command injection whose output is returned. WebProbe's own payloads,
/// not ported from Burp: [`OsCommandInjection::run`] sends them only when
/// "WebProbe extra checks" is on. Each payload runs `echo A$(echo B)` (or
/// the back-quote form) behind a different way out of the application's
/// command line. The request carries `A$(echo B)`; only a shell that ran it
/// answers `AB`, so finding `AB` in the response is proof and an echo of the
/// payload is not. `send` gets the value to inject and returns the request
/// sent and the response. Unix shells, then cmd.exe (`echo A^B`, where the
/// caret is dropped). An application that drops carets itself also answers
/// `AB`, so there the caret is escaped next, which cmd.exe prints as one.
pub fn os_cmd_output_hit(
    value: &str,
    mut send: impl FnMut(&str) -> Option<(Vec<u8>, Vec<u8>)>,
) -> Option<(String, Vec<u8>, Vec<u8>)> {
    let (a, b) = (rnd_letters(8), rnd_letters(8));
    let joined = format!("{a}{b}");
    let run = format!("echo {a}$(echo {b})");
    let caret = format!("{a}^{b}");
    let payloads = [
        // Substituted where the value stands, also inside double quotes.
        format!("{value}$({run})"),
        format!("{value}`echo {a}``echo {b}`"),
        // A new command after the application's own.
        format!("{value};{run};"),
        format!("{value}|{run}"),
        format!("{value}&&{run}"),
        format!("{value}\n{run}\n"),
        // Out of a single-quoted argument first.
        format!("{value}';{run};'"),
        // Windows cmd.exe: the caret is its escape character and is dropped,
        // so `A^B` prints AB. A Unix shell prints the caret, which is no hit.
        format!("{value}&echo {caret}&"),
        format!("{value}|echo {caret}"),
        format!("{value}\"&echo {caret}&\""),
    ];
    let shows = |response: &[u8], text: &str| {
        let parts = util::parse_http(response);
        let body = &response[parts.head_len.min(response.len())..];
        body.windows(text.len()).any(|w| w == text.as_bytes())
    };
    for payload in payloads {
        // One payload the server gives no answer to says nothing about the
        // next (#1837).
        let Some((request, response)) = send(&payload) else {
            continue;
        };
        if !shows(&response, &joined) {
            continue;
        }
        if payload.contains(&caret) {
            // cmd.exe reads what stands behind a pipe twice.
            let escaped = if payload.contains("|echo ") {
                "^^^^"
            } else {
                "^^"
            };
            let (a, b) = (rnd_letters(8), rnd_letters(8));
            let again = payload.replace(&caret, &format!("{a}{escaped}{b}"));
            if !send(&again).is_some_and(|(_, answer)| shows(&answer, &format!("{a}^{b}"))) {
                continue;
            }
        }
        return Some((payload, request, response));
    }
    None
}

/// FILE_PATH_TRAVERSAL, Burp's own flow (burp.Zp3a).
pub struct PathTraversal;

impl PointCheck for PathTraversal {
    fn id(&self) -> &'static str {
        "active.file-path-traversal"
    }
    fn issue(&self) -> &'static str {
        "File path traversal"
    }
    /// burp.Zp3a.Zh -> Zibp.ZZ: not on parameter names or HTTP headers (Zewr.ZY cases 1-4); server-side. Zibp.Zo's value rules are not ported (it depends on Zp3a's own flag and the point's ZO(), not established).
    fn applies_to(&self, ip: &InsertionPoint) -> bool {
        match &ip.kind {
            IpKind::ParamName(_) | IpKind::Header => false,
            IpKind::Query
            | IpKind::Body
            | IpKind::Json(_)
            | IpKind::GraphqlArg { .. }
            | IpKind::Multipart { .. }
            | IpKind::MultipartFilename { .. }
            | IpKind::Cookie
            | IpKind::PathFolder(_)
            | IpKind::PathFilename(_)
            | IpKind::EntireBody
            | IpKind::XmlParam { .. }
            | IpKind::XmlTag { .. }
            | IpKind::XmlAttr { .. }
            | IpKind::Base64 { .. }
            | IpKind::Extension(_) => true,
        }
    }
    fn server_side(&self) -> bool {
        true
    }
    fn run(&self, cx: &ScanCtx, _st: &mut ScanState, pt: &mut PointRun) {
        if cx.stopped() {
            return;
        }
        let ip = pt.ip;
        // scanner.audit_optimization.skip_ineffective_checks
        if crate::scan_config::unlike_a_file_name(&ip.decoded_value())
            && crate::scan_config::run_config(&cx.shared)
                .lock()
                .audit_optimization
                .skip_ineffective_checks
        {
            return;
        }
        let rec = Recorder::default();
        let send = |payload: &str| -> Option<String> {
            if cx.stopped() {
                return None;
            }
            let new_req = inject_payload(&cx.req, ip, payload);
            let resp = rec.send(cx, payload, new_req.as_bytes())?;
            let rp = util::parse_http(&resp);
            Some(String::from_utf8_lossy(&resp[rp.head_len.min(resp.len())..]).into_owned())
        };
        if let Some(hit) = run_traversal_check(
            &ip.decoded_value(),
            &cx.baseline.body,
            cx.settings.speed,
            send,
        ) {
            let control = traversal_control(&hit.payload);
            cx.report(vec![mk_point(
                "File path traversal",
                "high",
                "Firm",
                &cx.entry,
                ip,
                format!(
                    "Payload {:?} returned {} content (markers: {}); the negative control ({:?}) did not.",
                    encode_query_payload(&hit.payload),
                    hit.file,
                    hit.markers.join(", "),
                    encode_query_payload(&control),
                ),
            )
            .with_evidence(evidence([rec.last(&hit.payload), rec.last(&control)]))]);
        }
        cx.progress();
    }
}

/// Link manipulation (reflected) (burp.Zb_5).
pub struct LinkManipulation;

impl PointCheck for LinkManipulation {
    fn id(&self) -> &'static str {
        "active.link-manipulation"
    }
    fn issue(&self) -> &'static str {
        "Link manipulation (reflected)"
    }
    /// burp.Zb_5 has no applicability test: every kind; not server-side.
    fn applies_to(&self, ip: &InsertionPoint) -> bool {
        match &ip.kind {
            IpKind::Query
            | IpKind::Body
            | IpKind::Json(_)
            | IpKind::GraphqlArg { .. }
            | IpKind::Multipart { .. }
            | IpKind::MultipartFilename { .. }
            | IpKind::Cookie
            | IpKind::Header
            | IpKind::PathFolder(_)
            | IpKind::PathFilename(_)
            | IpKind::EntireBody
            | IpKind::XmlParam { .. }
            | IpKind::XmlTag { .. }
            | IpKind::XmlAttr { .. }
            | IpKind::ParamName(_)
            | IpKind::Base64 { .. }
            | IpKind::Extension(_) => true,
        }
    }
    fn server_side(&self) -> bool {
        false
    }
    fn run(&self, cx: &ScanCtx, _st: &mut ScanState, pt: &mut PointRun) {
        if cx.stopped() {
            return;
        }
        let ip = pt.ip;
        let rec = Recorder::default();
        let send = |payload: &str| -> Option<Vec<u8>> {
            if cx.stopped() {
                return None;
            }
            let new_req = inject_payload(&cx.req, ip, payload);
            rec.send(cx, payload, new_req.as_bytes())
        };
        if let Some(hit) = run_link_manip_check(&ip.decoded_value(), send) {
            cx.report(vec![
                mk_point(
                    "Link manipulation (reflected)",
                    "info",
                    "Firm",
                    &cx.entry,
                    ip,
                    format!(
                        "Injected URL {:?} became a link/redirect target: {:?}.",
                        hit.payload, hit.target
                    ),
                )
                .with_evidence(evidence([rec.last(&hit.payload)])),
            ]);
        }
        cx.progress();
    }
}

/// The G.11 reflected families share burp.Zb_5's applicability (every
/// insertion-point kind, not server-side) and differ only in probe and
/// reflection context; the impls below are that shape three times.
macro_rules! g11_reflected_check {
    ($name:ident, $id:literal, $issue:literal, $severity:literal, $runner:path, $doc:literal) => {
        #[doc = $doc]
        pub struct $name;

        impl PointCheck for $name {
            fn id(&self) -> &'static str {
                $id
            }
            fn issue(&self) -> &'static str {
                $issue
            }
            fn applies_to(&self, ip: &InsertionPoint) -> bool {
                match &ip.kind {
                    IpKind::Query
                    | IpKind::Body
                    | IpKind::Json(_)
                    | IpKind::GraphqlArg { .. }
                    | IpKind::Multipart { .. }
                    | IpKind::MultipartFilename { .. }
                    | IpKind::Cookie
                    | IpKind::Header
                    | IpKind::PathFolder(_)
                    | IpKind::PathFilename(_)
                    | IpKind::EntireBody
                    | IpKind::XmlParam { .. }
                    | IpKind::XmlTag { .. }
                    | IpKind::XmlAttr { .. }
                    | IpKind::ParamName(_)
                    | IpKind::Base64 { .. }
                    | IpKind::Extension(_) => true,
                }
            }
            fn server_side(&self) -> bool {
                false
            }
            fn run(&self, cx: &ScanCtx, _st: &mut ScanState, pt: &mut PointRun) {
                if cx.stopped() {
                    return;
                }
                let ip = pt.ip;
                let rec = Recorder::default();
                let send = |payload: &str| -> Option<Vec<u8>> {
                    if cx.stopped() {
                        return None;
                    }
                    let new_req = inject_payload(&cx.req, ip, &payload);
                    rec.send(cx, payload, new_req.as_bytes())
                };
                let hit = $runner(&ip.decoded_value(), &cx.baseline.raw, send);
                if let Some((payload, context, _resp)) = hit {
                    cx.report(vec![
                        mk_point(
                            $issue,
                            $severity,
                            "Tentative",
                            &cx.entry,
                            ip,
                            format!(
                                "The injected value <b>{}</b> was reflected in {}.",
                                util::html_encode(&payload),
                                context
                            ),
                        )
                        .with_evidence(evidence([rec.last(&payload)])),
                    ]);
                }
                cx.progress();
            }
        }
    };
}

g11_reflected_check!(
    CssInjectionReflected,
    "active.css-injection",
    "CSS injection (reflected)",
    "medium",
    crate::scan::run_css_reflected,
    "CSS injection (reflected), burp.Zb_5 -> Zw0x, KB 00501300: the probe must reflect in a CSS position (<style> text, a style attribute, a <link rel=stylesheet> href). Burp's payload literal and applicable-tag map are stripped (not established): plain token, contextual detection, REPLACE only. Severity Medium (KB); confidence not established: Tentative (a single contextual reflection, no breakout confirmation)."
);
g11_reflected_check!(
    HppReflected,
    "active.client-side-hpp",
    "Client-side HTTP parameter pollution (reflected)",
    "low",
    crate::scan::run_hpp_reflected,
    "Client-side HTTP parameter pollution (reflected), burp.Zb_5 -> Zi4q, KB 00501400: an `a&b=1` pair must add a parameter to the query of a link, a form target, a redirect or a URL in a script. Severity Low (KB); confidence not established: Tentative (a single contextual reflection, no confirmation probe)."
);
g11_reflected_check!(
    FormActionHijacking,
    "active.form-action-hijacking",
    "Form action hijacking (reflected)",
    "medium",
    crate::scan::run_form_action_reflected,
    "Form action hijacking (reflected), burp.Zb_5 -> Zc51, KB 00501500: an injected URL must become the site or path of a form's action or an element's formaction. Severity Medium (KB); confidence not established: Tentative (single request, no confirmation)."
);

/// File path manipulation (burp.Zsl1).
pub struct FilePathManipulation;

impl PointCheck for FilePathManipulation {
    fn id(&self) -> &'static str {
        "active.file-path-manipulation"
    }
    fn issue(&self) -> &'static str {
        "File path manipulation"
    }
    /// Part of burp.Zp3a (Zsl1): Zibp.ZZ type rules as PathTraversal, and
    /// Zp3a.Zw runs it only off URL path points (`!Zibp.ZR(point)`) and on a
    /// value that is not an http(s) URL (`!Zp3a.ZG()`); server-side.
    fn applies_to(&self, ip: &InsertionPoint) -> bool {
        match &ip.kind {
            IpKind::ParamName(_)
            | IpKind::Header
            | IpKind::PathFolder(_)
            | IpKind::PathFilename(_) => false,
            IpKind::Query
            | IpKind::Body
            | IpKind::Json(_)
            | IpKind::GraphqlArg { .. }
            | IpKind::Multipart { .. }
            | IpKind::MultipartFilename { .. }
            | IpKind::Cookie
            | IpKind::EntireBody
            | IpKind::XmlParam { .. }
            | IpKind::XmlTag { .. }
            | IpKind::XmlAttr { .. }
            | IpKind::Base64 { .. }
            | IpKind::Extension(_) => {
                let v = ip.decoded_value().to_ascii_lowercase();
                !v.starts_with("http:") && !v.starts_with("https:")
            }
        }
    }
    fn server_side(&self) -> bool {
        true
    }
    fn run(&self, cx: &ScanCtx, _st: &mut ScanState, pt: &mut PointRun) {
        if cx.stopped() || cx.baseline.raw.is_empty() {
            return;
        }
        let ip = pt.ip;
        let rec = Recorder::default();
        let mut send = |payload: &str| -> Option<Vec<u8>> {
            if cx.stopped() {
                return None;
            }
            let new_req = inject_payload(&cx.req, ip, payload);
            rec.send(cx, payload, new_req.as_bytes())
        };
        let value = ip.decoded_value();
        if let Some(hit) =
            run_file_path_manip_check(&value, &cx.baseline.raw, cx.settings.accuracy, &mut send)
        {
            // burp.Zsl1.java:111-128,179-203: demonstrate impact by pulling
            // one of Burp's known files from the selected directory.
            let known = known_file_follow_up(&value, &cx.baseline.raw, &mut send);
            let detail = match &known {
                Some(k) => format!(
                    "Same-file paths like {:?} and bogus paths like {:?} gave consistently different responses: the parameter selects a file (attributes: {:?}). The known file {} was retrieved with {:?} (marker {:?}, absent from the {:?} control).",
                    hit.valid, hit.invalid, hit.attributes, k.file, k.payload, k.marker, k.control
                ),
                None => format!(
                    "Same-file paths like {:?} and bogus paths like {:?} gave consistently different responses: the parameter selects a file (attributes: {:?}).",
                    hit.valid, hit.invalid, hit.attributes
                ),
            };
            let mut ev = vec![rec.last(&hit.valid), rec.last(&hit.invalid)];
            if let Some(k) = &known {
                ev.push(rec.last(&k.payload));
                ev.push(rec.last(&k.control));
            }
            cx.report(vec![
                mk_point(
                    "File path manipulation",
                    // A way to other files is a weakness; that the value is
                    // part of a path is not one yet.
                    if known.is_some() { "high" } else { "info" },
                    "Firm",
                    &cx.entry,
                    ip,
                    detail,
                )
                .with_evidence(evidence(ev)),
            ]);
        }
        cx.progress();
    }
}

/// Server-side includes injection (burp.Zexx).
pub struct SsiInjection;

impl PointCheck for SsiInjection {
    fn id(&self) -> &'static str {
        "active.ssi-injection"
    }
    fn issue(&self) -> &'static str {
        "SSI injection"
    }
    /// burp.Zexx.Zh (Zmw7.Zk): not on URL path folders, nor on the User-Agent and Referer headers (names compared lower-cased); server-side.
    fn applies_to(&self, ip: &InsertionPoint) -> bool {
        match &ip.kind {
            IpKind::PathFolder(_) => false,
            IpKind::Header => {
                !ip.name.eq_ignore_ascii_case("user-agent")
                    && !ip.name.eq_ignore_ascii_case("referer")
            }
            IpKind::Query
            | IpKind::Body
            | IpKind::Json(_)
            | IpKind::GraphqlArg { .. }
            | IpKind::Multipart { .. }
            | IpKind::MultipartFilename { .. }
            | IpKind::Cookie
            | IpKind::PathFilename(_)
            | IpKind::EntireBody
            | IpKind::XmlParam { .. }
            | IpKind::XmlTag { .. }
            | IpKind::XmlAttr { .. }
            | IpKind::ParamName(_)
            | IpKind::Base64 { .. }
            | IpKind::Extension(_) => true,
        }
    }
    fn server_side(&self) -> bool {
        true
    }
    fn run(&self, cx: &ScanCtx, st: &mut ScanState, pt: &mut PointRun) {
        if cx.stopped() {
            return;
        }
        template_collaborator::probe_include(cx, st, pt);
        let ip = pt.ip;
        let rec = Recorder::default();
        let send = |payload: &str| -> Option<String> {
            if cx.stopped() {
                return None;
            }
            let new_req = inject_payload(&cx.req, ip, payload);
            let resp = rec.send(cx, payload, new_req.as_bytes())?;
            let rp = util::parse_http(&resp);
            Some(String::from_utf8_lossy(&resp[rp.head_len.min(resp.len())..]).into_owned())
        };
        if let Some(hit) = run_ssi_check(&ip.value, send) {
            cx.report(vec![
                mk_point(
                    "SSI injection",
                    "high",
                    "Firm",
                    &cx.entry,
                    ip,
                    format!(
                        "SSI directives {:?} were processed by the server.",
                        hit.payload
                    ),
                )
                .with_evidence(evidence([
                    rec.last(&format!("{}{}", ip.value, hit.payload))
                ])),
            ]);
        } else if crate::scan_config::run_extra_checks(&cx.shared) {
            // WebProbe's conditional and ESI-comment probes, for processors
            // that do not implement #set/#echo.
            let mut rnd = || rnd_letters(10).to_ascii_lowercase();
            let send = |payload: &str| -> Option<String> {
                if cx.stopped() {
                    return None;
                }
                let new_req = inject_payload(&cx.req, ip, payload);
                let resp = rec.send(cx, payload, new_req.as_bytes())?;
                let rp = util::parse_http(&resp);
                Some(String::from_utf8_lossy(&resp[rp.head_len.min(resp.len())..]).into_owned())
            };
            if let Some((kind, payloads)) =
                crate::scan::run_include_probes(&ip.value, &mut rnd, send)
            {
                use crate::scan::IncludeKind;
                let h = util::html_encode;
                let detail = match kind {
                    IncludeKind::SsiConditional => format!(
                        "The server evaluates Server-Side Include directives in this input. The conditional <b>{}</b> rendered only its first branch, and <b>{}</b>, whose condition is false, rendered only its second; the directives themselves were not returned.",
                        h(&payloads[0]),
                        h(&payloads[1])
                    ),
                    IncludeKind::EsiComment => format!(
                        "The response passes through an Edge Side Includes processor: the input <b>{}</b> came back with its <code>&lt;!--esi --&gt;</code> comment unwrapped, which only an ESI processor does. ESI tags such as <code>esi:include</code> in this input may also be processed.",
                        h(&payloads[0])
                    ),
                };
                let ev: Vec<_> = payloads
                    .iter()
                    .filter_map(|p| rec.last(&format!("{}{p}", ip.value)))
                    .collect();
                cx.report(vec![
                    mk_point("SSI injection", "high", "Firm", &cx.entry, ip, detail)
                        .with_evidence(ev),
                ]);
            }
        }
        cx.progress();
    }
}

/// Server-side template / code injection (burp.Zi6p.Znq).
pub struct TemplateInjection;

impl PointCheck for TemplateInjection {
    fn id(&self) -> &'static str {
        "active.server-side-template-injection"
    }
    fn issue(&self) -> &'static str {
        "Server-side template injection"
    }
    /// burp.Zi6p.Zh: every kind, server-side (ZA.Zn(Zr)).
    fn applies_to(&self, ip: &InsertionPoint) -> bool {
        match &ip.kind {
            IpKind::Query
            | IpKind::Body
            | IpKind::Json(_)
            | IpKind::GraphqlArg { .. }
            | IpKind::Multipart { .. }
            | IpKind::MultipartFilename { .. }
            | IpKind::Cookie
            | IpKind::Header
            | IpKind::PathFolder(_)
            | IpKind::PathFilename(_)
            | IpKind::EntireBody
            | IpKind::XmlParam { .. }
            | IpKind::XmlTag { .. }
            | IpKind::XmlAttr { .. }
            | IpKind::ParamName(_)
            | IpKind::Base64 { .. }
            | IpKind::Extension(_) => true,
        }
    }
    fn server_side(&self) -> bool {
        true
    }
    fn run(&self, cx: &ScanCtx, st: &mut ScanState, pt: &mut PointRun) {
        if cx.stopped() {
            return;
        }
        // Before the gate: a blind expression changes no answer.
        template_collaborator::probe_templates(cx, st, pt);
        let ip = pt.ip;
        let rec = Recorder::default();
        let send = |payload: &str| -> Option<String> {
            if cx.stopped() {
                return None;
            }
            let new_req = inject_payload(&cx.req, ip, payload);
            let resp = rec.send(cx, payload, new_req.as_bytes())?;
            let rp = util::parse_http(&resp);
            Some(String::from_utf8_lossy(&resp[rp.head_len.min(resp.len())..]).into_owned())
        };
        let gate = crate::scan::SstiGate::new();
        let first = inject_payload(&cx.req, ip, &format!("{}{}", ip.value, gate.payload));
        if let Some(resp) = cx.send(first.as_bytes()) {
            let (status, body) = status_body(&resp);
            let base = status_body(&cx.baseline.raw).0;
            if !gate.opens(base, status, &String::from_utf8_lossy(body)) {
                cx.progress();
                return;
            }
        }
        let extra = crate::scan_config::run_extra_checks(&cx.shared);
        if let Some(hit) = run_ssti_check(&ip.value, extra, send) {
            cx.report(vec![
                mk_point(
                    "Server-side template injection",
                    "high",
                    "Tentative",
                    &cx.entry,
                    ip,
                    format!(
                        "Template expression {:?} ({}) was evaluated by the server.",
                        hit.payload, hit.engine
                    ),
                )
                .with_evidence(evidence([
                    rec.last(&format!("{}{}", ip.value, hit.payload))
                ])),
            ]);
        }
        cx.progress();
    }
}

/// Added to an XSS issue whose payload came back in another letter case.
const OTHER_CASE: &str = " It came back in another letter case. Markup has no case; script in it has to be written without letters, or as character references in an event handler.";

/// Why markup behind a NUL byte is shown at `point`: a check of the file name
/// that ends there, or an error page about the byte that prints the value.
fn nul_byte_reason(point: &str, original: &[u8], answer: Option<&[u8]>) -> String {
    let is_error = |resp: &[u8]| crate::resource_pool::status_of(resp).is_some_and(|s| s >= 400);
    if answer.is_some_and(is_error) && !is_error(original) {
        format!(
            "A NUL byte in the {point} makes the application answer with an error that prints the value."
        )
    } else {
        format!(
            "The {point} is reflected only when it holds an allowed file name, but the check stops at a NUL byte."
        )
    }
}

#[test]
fn an_error_about_a_nul_byte_is_no_file_name_check() {
    let (ok, bad): (&[u8], &[u8]) = (
        b"HTTP/1.1 200 OK\r\n\r\n",
        b"HTTP/2 400 Bad Request\r\n\r\n",
    );
    let reason = |original, answer| nul_byte_reason("img parameter", original, Some(answer));
    assert!(reason(ok, bad).contains("answer with an error"));
    assert!(reason(ok, ok).contains("the check stops at a NUL byte"));
    // An error either way says nothing of the byte.
    assert!(reason(bad, bad).contains("the check stops at a NUL byte"));
}

/// How often an XSS probe that its answer does not show is sent again. A form
/// that saves a value and prints what is saved can print the value of a
/// request that ran beside it. Only requests that can save something get
/// this, and the marker only where the page showed the original value, so
/// that the many inputs that are never shown cost nothing more.
fn lost_probes(cx: &ScanCtx, ip: &InsertionPoint) -> webprobe_xss::Again {
    let reads = ["GET ", "HEAD ", "OPTIONS "];
    if reads.iter().any(|m| cx.req.starts_with(m)) {
        return webprobe_xss::Again::default();
    }
    let shown = ip.value.len() >= 3
        && util::find_sub(status_body(&cx.baseline.raw).1, ip.value.as_bytes()).is_some();
    webprobe_xss::Again {
        marker: if shown { 3 } else { 0 },
        payloads: 12,
    }
}

/// Reflected XSS, Burp's breakout engine (burp.Zi6p).
pub struct ReflectedXss;

impl PointCheck for ReflectedXss {
    fn id(&self) -> &'static str {
        "active.xss-reflected"
    }
    fn issue(&self) -> &'static str {
        "Cross-site scripting (reflected)"
    }
    /// burp.Zi6p.Zh: every kind, server-side: Burp's XSS engine also skips the server-side skip list.
    fn applies_to(&self, ip: &InsertionPoint) -> bool {
        match &ip.kind {
            IpKind::Query
            | IpKind::Body
            | IpKind::Json(_)
            | IpKind::GraphqlArg { .. }
            | IpKind::Multipart { .. }
            | IpKind::MultipartFilename { .. }
            | IpKind::Cookie
            | IpKind::Header
            | IpKind::PathFolder(_)
            | IpKind::PathFilename(_)
            | IpKind::EntireBody
            | IpKind::XmlParam { .. }
            | IpKind::XmlTag { .. }
            | IpKind::XmlAttr { .. }
            | IpKind::ParamName(_)
            | IpKind::Base64 { .. }
            | IpKind::Extension(_) => true,
        }
    }
    fn server_side(&self) -> bool {
        true
    }
    fn run(&self, cx: &ScanCtx, st: &mut ScanState, pt: &mut PointRun) {
        if cx.stopped() {
            return;
        }
        // A page this scan never sees: slots only when stored XSS is on.
        callout::probe_script(cx, st, pt);
        let ip = pt.ip;
        let rec = Recorder::default();
        let send = |payload: &str| -> Option<Vec<u8>> {
            if cx.stopped() {
                return None;
            }
            let new_req = inject_payload(&cx.req, ip, payload);
            rec.send(cx, payload, new_req.as_bytes())
        };
        let hit = webprobe_xss::run_xss_check_again(&ip.value, lost_probes(cx, ip), send);
        // WebProbe extra: a value that must end in a file name (an image
        // allowlist) may be checked only up to a NUL byte. The original
        // value, a NUL, then each probe.
        let nul_hit = if hit.is_none()
            && crate::scan_config::run_extra_checks(&cx.shared)
            && file_name_value(&ip.value)
        {
            let url_encoded =
                ip.parent.is_none() && matches!(ip.kind, IpKind::Query | IpKind::Body);
            let prefix = format!("{}{}", ip.value, if url_encoded { "%00" } else { "\u{0}" });
            webprobe_xss::run_xss_check("", |payload: &str| {
                if cx.stopped() {
                    return None;
                }
                let full = format!("{prefix}{payload}");
                let new_req = inject_payload(&cx.req, ip, &full);
                rec.send(cx, &full, new_req.as_bytes())
            })
            .map(|mut h| {
                h.payload = format!("{prefix}{}", h.payload);
                h
            })
        } else {
            None
        };
        // #1185: a text/plain (or other non-markup) response is reported at
        // Information whichever variant reflected the markup.
        let unrendered_note = |key: &str| {
            rec.last(key)
                .and_then(|e| e.response)
                .and_then(|r| unrendered_note(&r))
        };
        if let Some(h) = &nul_hit {
            let note = unrendered_note(&h.payload);
            cx.report(vec![
                mk_point(
                    "Cross-site scripting (reflected)",
                    if note.is_some() { "info" } else { reflected_xss_severity(&ip.kind) },
                    "Firm",
                    &cx.entry,
                    ip,
                    format!(
                        "{} Payload {:?}, the original value followed by a NUL byte and markup, was reflected unencoded in reflection context {}.{}",
                        nul_byte_reason(
                            &ip.describe_short(false),
                            &cx.baseline.raw,
                            rec.last(&h.payload).and_then(|e| e.response).as_deref(),
                        ),
                        h.payload,
                        h.context,
                        note.as_deref().unwrap_or("")
                    ),
                )
                .with_evidence(evidence([rec.last(&h.payload)])),
            ]);
        }
        if hit.is_none()
            && nul_hit.is_none()
            && crate::scan_config::run_extra_checks(&cx.shared)
            && let Some((spelling, key)) = decode_breakout(cx, ip, &rec)
        {
            let note = unrendered_note(&key);
            cx.report(vec![
                mk_point(
                    "Cross-site scripting (reflected)",
                    if note.is_some() { "info" } else { reflected_xss_severity(&ip.kind) },
                    "Firm",
                    &cx.entry,
                    ip,
                    format!(
                        "The application removes literal angle brackets from the {} but decodes {spelling} afterwards: a tag whose brackets were spelled as {spelling} came back as live markup, twice with different random tag names. A filter that runs before decoding does not stop an attacker who spells the markup in the encoding the application decodes.{}",
                        ip.describe_short(false),
                        note.as_deref().unwrap_or("")
                    ),
                )
                .with_evidence(evidence([rec.last(&key)])),
            ]);
        } else if hit.is_none() && nul_hit.is_none() && pt.in_script_or_attribute {
            breakout_probe(cx, ip);
        }
        if let Some(hit) = hit {
            let (severity, note) = match unrendered_note(&hit.payload) {
                Some(note) => ("info", note),
                None => (reflected_xss_severity(&ip.kind), String::new()),
            };
            cx.report(vec![
                mk_point(
                    "Cross-site scripting (reflected)",
                    severity,
                    "Certain",
                    &cx.entry,
                    ip,
                    format!(
                        "Payload {:?} was reflected {} in the response, in reflection context {}.{}{}{note}",
                        hit.payload,
                        if hit.in_attribute_script {
                            "inside a script"
                        } else {
                            "unencoded"
                        },
                        hit.context,
                        if hit.other_case { OTHER_CASE } else { "" },
                        if hit.in_attribute_script {
                            ATTRIBUTE_SCRIPT
                        } else {
                            ""
                        }
                    ),
                )
                .with_evidence(evidence([rec.last(&hit.payload)])),
            ]);
        }
        cx.progress();
    }
}

/// How a quote that is encoded for HTML still ends a string.
const ATTRIBUTE_SCRIPT: &str = " It stands in a string of the script that an attribute holds. The browser decodes the HTML entities of the attribute, and the percent-encoding of a javascript: address, before it runs the script, so neither keeps the value in the string. It has to be encoded for the script first.";

/// A value that ends in a file name with a short extension (`owl.jpg`).
fn file_name_value(value: &str) -> bool {
    value.rsplit_once('.').is_some_and(|(stem, ext)| {
        !stem.is_empty()
            && (2..=4).contains(&ext.len())
            && ext.bytes().all(|b| b.is_ascii_alphanumeric())
    })
}

/// Angle brackets spelled in an encoding the application may decode after
/// filtering: HTML entities, backslash hex escapes, overlong two-byte UTF-8,
/// and three-byte UTF-8 with invalid continuation bytes (decoded only by a
/// decoder that masks without validating).
const DECODE_SPELLINGS: [(&str, &[u8], &[u8]); 4] = [
    ("HTML entities", b"&lt;", b"&gt;"),
    ("backslash hex escapes", b"\\x3c", b"\\x3e"),
    ("overlong UTF-8", &[0xC0, 0xBC], &[0xC0, 0xBE]),
    (
        "unvalidated three-byte UTF-8",
        &[0xE0, 0x40, 0x7C],
        &[0xE0, 0x40, 0x7E],
    ),
];

/// WebProbe extra (not in Burp, whose chain sends each payload raw,
/// %-encoded and NUL-prefixed only): a tag with its brackets spelled in each
/// [`DECODE_SPELLINGS`] form, appended to the value. A hit needs the
/// decoded tag `<name>` in an HTML response, twice with fresh random names.
/// Returns the spelling and the evidence key of the first probe.
fn decode_breakout(
    cx: &ScanCtx,
    ip: &InsertionPoint,
    rec: &Recorder,
) -> Option<(&'static str, String)> {
    'spelling: for (name, lt, gt) in DECODE_SPELLINGS {
        let mut first = None;
        for _ in 0..2 {
            if cx.stopped() {
                return None;
            }
            let tag = format!("wp{}", rnd_letters(8));
            // A raw `;` splits or drops a URL-encoded pair on many stacks
            // (Go's query parser drops it); the query encoder leaves `%`
            // alone, so the entity's `;` goes as `%3B` there.
            let url_encoded =
                ip.parent.is_none() && matches!(ip.kind, IpKind::Query | IpKind::Body);
            let spell = |b: &[u8]| -> Vec<u8> {
                if url_encoded {
                    b.iter()
                        .flat_map(|&c| if c == b';' { b"%3B".to_vec() } else { vec![c] })
                        .collect()
                } else {
                    b.to_vec()
                }
            };
            let mut payload = ip.value.as_bytes().to_vec();
            payload.extend(spell(lt));
            payload.extend_from_slice(tag.as_bytes());
            payload.extend(spell(gt));
            let raw = crate::scan::insertion::inject_payload_bytes(&cx.req, ip, &payload);
            let key = format!("decode:{name}:{tag}");
            let Some(resp) = rec.send(cx, &key, &raw) else {
                continue 'spelling;
            };
            let html = util::get_header(&util::parse_http(&resp).headers, "Content-Type")
                .is_none_or(|ct| ct.to_ascii_lowercase().contains("html"));
            let (_, body) = status_body(&resp);
            let live = format!("<{tag}>");
            if !html || !body.windows(live.len()).any(|w| w == live.as_bytes()) {
                continue 'spelling;
            }
            first.get_or_insert(key);
        }
        return first.map(|k| (name, k));
    }
    None
}

/// Cross-site scripting (stored), burp.Zi6p.ZZ.
pub struct StoredXss;

impl StoredCheck for StoredXss {
    fn id(&self) -> &'static str {
        "active.xss-stored"
    }
    fn issue(&self) -> &'static str {
        "Cross-site scripting (stored)"
    }
    /// burp.Zi6p.Zh (stored half Zi6p.ZZ): every kind, server-side.
    fn applies_to(&self, ip: &InsertionPoint) -> bool {
        match &ip.kind {
            IpKind::Query
            | IpKind::Body
            | IpKind::Json(_)
            | IpKind::GraphqlArg { .. }
            | IpKind::Multipart { .. }
            | IpKind::MultipartFilename { .. }
            | IpKind::Cookie
            | IpKind::Header
            | IpKind::PathFolder(_)
            | IpKind::PathFilename(_)
            | IpKind::EntireBody
            | IpKind::XmlParam { .. }
            | IpKind::XmlTag { .. }
            | IpKind::XmlAttr { .. }
            | IpKind::ParamName(_)
            | IpKind::Base64 { .. }
            | IpKind::Extension(_) => true,
        }
    }
    fn server_side(&self) -> bool {
        true
    }
    /// burp.Zi6p.Zw -> ZZ in stored mode (the Zehl is a burp.Zpqv): the
    /// breakout engine, each payload sent to the injection item and the
    /// retrieval item's own request replayed after it (burp.Zpqv.Z_).
    fn run(&self, cx: &PairCtx) {
        let pair = &cx.pair;
        let ip = &pair.point;
        let log: RefCell<Vec<(String, ScanEvidence)>> = RefCell::new(Vec::new());
        let last = |chain: Vec<(String, Option<Vec<u8>>)>, key: &str| -> Option<Vec<u8>> {
            let (req, resp) = chain.into_iter().last()?;
            log.borrow_mut().push((
                key.to_string(),
                cx.record_exchange(req.as_bytes(), resp.as_deref())?,
            ));
            resp
        };
        let send = |payload: &str| -> Option<Vec<u8>> {
            last(
                cx.send_following(&pair.item, &inject_payload(&pair.item.req, ip, payload)),
                payload,
            )
        };
        let retrieve = |_: usize| -> Option<Vec<u8>> {
            last(cx.send_following(&pair.retrieval, &pair.retrieval.req), "")
        };
        if let Some(hit) = active_checks::run_stored_xss_check(&ip.value, 1, send, retrieve) {
            let log = log.borrow();
            let at = log.iter().rposition(|(k, _)| *k == hit.payload);
            let ev: Vec<ScanEvidence> = at
                .map(|i| {
                    log[i..(i + 2).min(log.len())]
                        .iter()
                        .map(|(_, e)| e.clone())
                        .collect()
                })
                .unwrap_or_default();
            let retrieval = pair.retrieval.req.lines().next().unwrap_or("").to_string();
            let note = (ev.last())
                .and_then(|e| e.response.as_ref())
                .and_then(|r| unrendered_note(r));
            cx.report(vec![mk_point(
                "Cross-site scripting (stored)",
                if note.is_some() { "info" } else { "high" },
                "Certain",
                &pair.item.entry,
                ip,
                format!(
                    "Payload {:?} submitted in the {} was stored and returned unencoded (context {}) in the response to the later request {retrieval:?} ({}).{}{}",
                    hit.payload,
                    ip.describe_short(false),
                    hit.context,
                    pair.retrieval.url(),
                    if hit.other_case { OTHER_CASE } else { "" },
                    note.as_deref().unwrap_or("")
                ),
            )
            .with_evidence(ev)]);
        }
        cx.progress();
    }
}

/// The G.11 stored families share burp.Zb_5's stored half (the Ze20 /
/// Zw0x / Zi4q / Zc51 selectors through the stored registry): every
/// insertion-point kind, and not server-side, matching their reflected
/// halves. Each probe is sent to the pair's injection item and the
/// retrieval item's own request is replayed after it (burp.Zpqv.Z_).
/// Stored G.11 checks submit their probes into the live application
/// (comment fields, profiles and the like), as every stored-input
/// scanner does; the probes are inert tokens and URLs, but operators
/// should expect them to persist where the application stores input.
/// No cleanup is attempted. Only GET/HEAD retrieval is replayed, and a
/// first G.11 hit stops later G.11 families for this pair.
macro_rules! g11_stored_check {
    ($name:ident, $id:literal, $issue:literal, $severity:literal, $confidence:literal, $probes:expr, $hit:expr, $doc:literal) => {
        #[doc = $doc]
        pub struct $name;

        impl StoredCheck for $name {
            fn id(&self) -> &'static str {
                $id
            }
            fn issue(&self) -> &'static str {
                $issue
            }
            /// burp.Zb_5's stored half has no applicability test: every kind.
            fn applies_to(&self, ip: &InsertionPoint) -> bool {
                match &ip.kind {
                    IpKind::Query
                    | IpKind::Body
                    | IpKind::Json(_) | IpKind::GraphqlArg { .. }
                    | IpKind::Multipart { .. }
                    | IpKind::MultipartFilename { .. }
                    | IpKind::Cookie
                    | IpKind::Header
                    | IpKind::PathFolder(_)
                    | IpKind::PathFilename(_)
                    | IpKind::EntireBody
                    | IpKind::XmlParam { .. }
                    | IpKind::XmlTag { .. }
                    | IpKind::XmlAttr { .. }
                    | IpKind::ParamName(_)
                    | IpKind::Base64 { .. }
                    | IpKind::Extension(_) => true,
                }
            }
            fn server_side(&self) -> bool {
                false
            }
            fn run(&self, cx: &PairCtx) {
                if cx.stopped() || !cx.g11_allowed() {
                    return;
                }
                let pair = &cx.pair;
                let ip = &pair.point;
                let log: RefCell<Vec<ScanEvidence>> = RefCell::new(Vec::new());
                let send = |payload: &str| -> Option<Vec<u8>> {
                    if cx.stopped() {
                        return None;
                    }
                    let chain = cx.send_following(&pair.item, &inject_payload(&pair.item.req, ip, payload));
                    let (req, resp) = chain.into_iter().last()?;
                    log.borrow_mut().push(cx.record_exchange(req.as_bytes(), resp.as_deref())?);
                    resp
                };
                let retrieve = || -> Option<Vec<u8>> {
                    if cx.stopped() {
                        return None;
                    }
                    let chain = cx.send_following(&pair.retrieval, &pair.retrieval.req);
                    let (req, resp) = chain.into_iter().last()?;
                    log.borrow_mut().push(cx.record_exchange(req.as_bytes(), resp.as_deref())?);
                    resp
                };
                if let Some((probe, what)) = crate::scan::run_g11_stored(&$probes, send, retrieve, $hit) {
                    cx.note_g11_hit();
                    let log = log.borrow();
                    let ev: Vec<ScanEvidence> = log.iter().rev().take(2).rev().cloned().collect();
                    cx.report(vec![mk_point(
                        $issue,
                        $severity,
                        $confidence,
                        &pair.item.entry,
                        ip,
                        format!(
                            "The value <b>{}</b>, submitted in the {} in a previous request, was stored and returned in {} in the response to the later request {:?} ({}).",
                            util::html_encode(&probe),
                            ip.describe_short(false),
                            what,
                            pair.retrieval.req.lines().next().unwrap_or(""),
                            pair.retrieval.url()
                        ),
                    )
                    .with_evidence(ev)]);
                }
                cx.progress();
            }
        }
    };
}

g11_stored_check!(
    LinkManipulationStored,
    "active.link-manipulation-stored",
    "Link manipulation (stored)",
    "info",
    "Firm",
    crate::scan::g11_link_probes(),
    crate::scan::g11_link_stored_hit,
    "Link manipulation (stored), burp.Zb_5 -> Ze20, KB 00501004: the Zpyp probes (random host/path under http://, https://, //, \\/ - established literals) must come back as a link or redirect target of the retrieval response. Severity Information (KB); confidence not established: Firm."
);
g11_stored_check!(
    CssInjectionStored,
    "active.css-injection-stored",
    "CSS injection (stored)",
    "medium",
    "Tentative",
    crate::scan::g11_css_probes(),
    |resp: &[u8], probe: &str| crate::scan::g11_stored_context_hit(
        resp,
        probe,
        crate::scan::g11_css_match
    ),
    "CSS injection (stored), burp.Zb_5 -> Zw0x, KB 00501301: the token probe must be returned in a CSS position (<style> text, a style attribute, a <link rel=stylesheet> href) of the retrieval response. Severity Medium (KB); confidence not established: Tentative (retrieval proves storage, not breakout)."
);
g11_stored_check!(
    HppStored,
    "active.client-side-hpp-stored",
    "Client-side HTTP parameter pollution (stored)",
    "low",
    "Tentative",
    crate::scan::g11_hpp_probes(),
    crate::scan::added_parameter,
    "Client-side HTTP parameter pollution (stored), burp.Zb_5 -> Zi4q, KB 00501401: an `a&b=1` pair must add a parameter to the query of a URL in the retrieval response. Severity Low (KB); confidence not established: Tentative (retrieval proves storage, not exploitability)."
);
g11_stored_check!(
    FormActionHijackingStored,
    "active.form-action-hijacking-stored",
    "Form action hijacking (stored)",
    "medium",
    "Tentative",
    crate::scan::g11_form_action_probes(),
    crate::scan::form_led_elsewhere,
    "Form action hijacking (stored), burp.Zb_5 -> Zc51, KB 00501501: the injected URL must be returned as a form's action or an element's formaction in the retrieval response. Severity Medium (KB); confidence not established: Tentative (retrieval proves storage, not exploitability)."
);

/// Client-side template injection, burp.Zrmh.
pub struct ClientTemplateInjection;

impl PointCheck for ClientTemplateInjection {
    fn id(&self) -> &'static str {
        "active.client-side-template-injection"
    }
    fn issue(&self) -> &'static str {
        "Client-side template injection"
    }
    /// burp.Zrmh has no applicability test: every kind; not server-side.
    fn applies_to(&self, ip: &InsertionPoint) -> bool {
        match &ip.kind {
            IpKind::Query
            | IpKind::Body
            | IpKind::Json(_)
            | IpKind::GraphqlArg { .. }
            | IpKind::Multipart { .. }
            | IpKind::MultipartFilename { .. }
            | IpKind::Cookie
            | IpKind::Header
            | IpKind::PathFolder(_)
            | IpKind::PathFilename(_)
            | IpKind::EntireBody
            | IpKind::XmlParam { .. }
            | IpKind::XmlTag { .. }
            | IpKind::XmlAttr { .. }
            | IpKind::ParamName(_)
            | IpKind::Base64 { .. }
            | IpKind::Extension(_) => true,
        }
    }
    fn server_side(&self) -> bool {
        false
    }
    fn run(&self, cx: &ScanCtx, _st: &mut ScanState, pt: &mut PointRun) {
        if cx.stopped() {
            return;
        }
        let ip = pt.ip;
        let rec = Recorder::default();
        let send = |payload: &str| -> Option<Vec<u8>> {
            if cx.stopped() {
                return None;
            }
            rec.send(cx, payload, inject_payload(&cx.req, ip, payload).as_bytes())
        };
        // Version banner lookup (burp.Zr54.ZK): same-origin scripts only.
        let fetch_script = |src: &str| -> Option<Vec<u8>> {
            let path = same_origin_path(src, cx.entry.https, &cx.host_hdr, &cx.parts.path)?;
            cx.send(get_request_like(&cx.req, &path).as_bytes())
        };
        if let Some(hit) = active_checks::run_csti_check(&ip.value, send, fetch_script) {
            cx.report(vec![mk_point(
                "Client-side template injection",
                "high",
                hit.confidence(),
                &cx.entry,
                ip,
                format!(
                    "The template expression {} submitted as {:?} was returned unencoded ({:?}) inside an AngularJS ng-app scope.{}",
                    active_checks::CSTI_EXPR,
                    hit.payload,
                    hit.reflection,
                    hit.angular_version.as_deref().map(|v| format!(" The page loads {v}.")).unwrap_or_default()
                ),
            )
            .with_evidence(evidence([rec.last(&hit.payload)]))]);
        }
        cx.progress();
    }
}

/// PHP code injection, echo-based (burp.Zsn3 -> Zgeo.Zv -> Zxvv), on
/// file-upload points only (Zcgg.Zw: the multipart parts that carry a
/// filename). Burp's timing half of Zsn3 (Zwj_) runs as [`CodeInjectionTime`].
pub struct PhpCodeInjection;

impl PointCheck for PhpCodeInjection {
    fn id(&self) -> &'static str {
        "active.php-code-injection"
    }
    fn issue(&self) -> &'static str {
        "PHP code injection"
    }
    /// burp.Zsn3 (echo half) on file-upload parts only (Zcgg.Zw); server-side
    /// (Zsn3.Zh: Zg.Zn(ZS)).
    fn applies_to(&self, ip: &InsertionPoint) -> bool {
        match &ip.kind {
            IpKind::Multipart { filename, .. } => filename.is_some(),
            IpKind::MultipartFilename { .. } => false,
            IpKind::Query
            | IpKind::Body
            | IpKind::Json(_)
            | IpKind::GraphqlArg { .. }
            | IpKind::Cookie
            | IpKind::Header
            | IpKind::PathFolder(_)
            | IpKind::PathFilename(_)
            | IpKind::EntireBody
            | IpKind::XmlParam { .. }
            | IpKind::XmlTag { .. }
            | IpKind::XmlAttr { .. }
            | IpKind::ParamName(_)
            | IpKind::Base64 { .. }
            | IpKind::Extension(_) => false,
        }
    }
    fn server_side(&self) -> bool {
        true
    }
    fn run(&self, cx: &ScanCtx, st: &mut ScanState, pt: &mut PointRun) {
        let (idx, ip) = (pt.idx, pt.ip);
        let IpKind::Multipart {
            index,
            filename: Some(orig),
        } = &ip.kind
        else {
            return;
        };
        if cx.stopped() {
            return;
        }
        let token = active_checks::rnd_id(20);
        // The Collaborator half (burp.Zxvv.ZQ): the same uploaded file also
        // resolves a Collaborator name, when the scan has an id for it.
        let collab = oob_slot(&cx.oob, idx, &ip.name, "php", &mut st.oob_used)
            .map(|(_, t, d)| (t.clone(), active_checks::php_collaborator_host(t, d)));
        let rec = Recorder::default();
        let send = |fname: &str, ct: &str, content: &str| -> Option<Vec<u8>> {
            rec.send(
                cx,
                fname,
                with_multipart_part(&cx.req, *index, content, Some(fname), Some(ct)).as_bytes(),
            )
        };
        // Each redirect is relative to the request it answered.
        let mut at = cx.parts.path.clone();
        let follow = |loc: &str| -> Option<Vec<u8>> {
            at = same_origin_path(loc, cx.entry.https, &cx.host_hdr, &at)?;
            rec.send(cx, "", get_request_like(&cx.req, &at).as_bytes())
        };
        let hit = active_checks::run_php_echo_check(
            orig,
            &token,
            collab.as_ref().map(|(_, h)| h.as_str()),
            send,
            follow,
        );
        if hit.is_none()
            && let Some((id, host)) = &collab
        {
            // Raised when the id sees a DNS lookup (burp.Zxvv.ZR).
            let filename = active_checks::php_upload_filename(orig, &token);
            let issue = mk_point(
                    "PHP code injection",
                    "high",
                    "Certain",
                    &cx.entry,
                    ip,
                    format!(
                        "A file named {filename:?} was uploaded with PHP code that calls gethostbyname(\"{host}\"). The application performed a DNS lookup of the Collaborator id {id}, so the server executed the uploaded PHP code."
                    ),
                )
                .with_evidence(rec.since_last(&filename).into_iter().take(1).collect());
            cx.shared.oob.register(id.clone(), Some("DNS"), issue);
        }
        if let Some(hit) = hit {
            let mut ev = rec.since_last(&hit.filename);
            ev.truncate(hit.hop + 1);
            cx.report(vec![mk_point(
                "PHP code injection",
                "high",
                "Certain",
                &cx.entry,
                ip,
                format!(
                    "A file named {:?} was uploaded with the content {:?}. The response{} contained {}, the result of the evaluated expression, so the server executed the uploaded PHP code.",
                    hit.filename,
                    hit.payload,
                    if hit.hop > 0 { format!(" after {} redirect(s)", hit.hop) } else { String::new() },
                    hit.expected
                ),
            )
            .with_evidence(ev)]);
        }
        cx.progress();
    }
}

/// Input returned in response (reflected), burp.Zr02: a random marker
/// replacing, then appended to, the value (Zwe8.PLAIN_REFLECTION_TYPES);
/// reported as information with certain confidence when it comes back.
pub struct InputReflected;

impl PointCheck for InputReflected {
    fn id(&self) -> &'static str {
        "active.input-returned-reflected"
    }
    fn issue(&self) -> &'static str {
        "Input returned in response (reflected)"
    }
    /// burp.Zr02 has no applicability test: every kind; not server-side.
    fn applies_to(&self, ip: &InsertionPoint) -> bool {
        match &ip.kind {
            IpKind::Query
            | IpKind::Body
            | IpKind::Json(_)
            | IpKind::GraphqlArg { .. }
            | IpKind::Multipart { .. }
            | IpKind::MultipartFilename { .. }
            | IpKind::Cookie
            | IpKind::Header
            | IpKind::PathFolder(_)
            | IpKind::PathFilename(_)
            | IpKind::EntireBody
            | IpKind::XmlParam { .. }
            | IpKind::XmlTag { .. }
            | IpKind::XmlAttr { .. }
            | IpKind::ParamName(_)
            | IpKind::Base64 { .. }
            | IpKind::Extension(_) => true,
        }
    }
    fn server_side(&self) -> bool {
        false
    }
    fn run(&self, cx: &ScanCtx, _st: &mut ScanState, pt: &mut PointRun) {
        if cx.stopped() {
            return;
        }
        let ip = pt.ip;
        let value = &ip.value;
        for append in [false, true] {
            let marker: String = {
                use rand::Rng;
                let mut g = rand::thread_rng();
                (0..10)
                    .map(|_| (b'a' + g.gen_range(0..26)) as char)
                    .collect()
            };
            let v = if append {
                format!("{value}{marker}")
            } else {
                marker.clone()
            };
            let new_req = inject_payload(&cx.req, ip, &v);
            let resp = cx.send(new_req.as_bytes());
            // Anywhere in the response, headers included: on a fresh
            // project Burp reports lab /redirect, whose value comes
            // back only in Location (scan 5, 2026-11-16). The earlier
            // "body only" reading (fnd_56) came from a reused project,
            // where the REST API lists only issues new to the project.
            let reflected = resp
                .as_ref()
                .is_some_and(|r| r.windows(marker.len()).any(|w| w == marker.as_bytes()));
            if reflected {
                // Burp's own sentence with its point wording (burp.Zsg0.ZD;
                // live 52685 on Juice Shop: "The value of the URL path
                // filename is copied into the application's response.").
                let mut issue = mk(
                    "info",
                    "Input returned in response (reflected)",
                    &cx.entry,
                    format!(
                        "The {} is copied into the application's response.",
                        ip.describe_bold()
                    ),
                );
                issue.confidence = "Certain".into();
                cx.report(vec![issue.with_evidence(vec![ScanEvidence::new(
                    new_req.as_bytes(),
                    resp.as_deref(),
                )])]);
                break;
            }
        }
        cx.progress();
    }
}

/// HTTP response header injection, Burp's own flow (burp.Zwi).
pub struct HeaderInjection;

impl PointCheck for HeaderInjection {
    fn id(&self) -> &'static str {
        "active.http-response-header-injection"
    }
    fn issue(&self) -> &'static str {
        "HTTP response header injection"
    }
    /// burp.Zwi has no applicability test: every kind; not server-side.
    fn applies_to(&self, ip: &InsertionPoint) -> bool {
        match &ip.kind {
            IpKind::Query
            | IpKind::Body
            | IpKind::Json(_)
            | IpKind::GraphqlArg { .. }
            | IpKind::Multipart { .. }
            | IpKind::MultipartFilename { .. }
            | IpKind::Cookie
            | IpKind::Header
            | IpKind::PathFolder(_)
            | IpKind::PathFilename(_)
            | IpKind::EntireBody
            | IpKind::XmlParam { .. }
            | IpKind::XmlTag { .. }
            | IpKind::XmlAttr { .. }
            | IpKind::ParamName(_)
            | IpKind::Base64 { .. }
            | IpKind::Extension(_) => true,
        }
    }
    fn server_side(&self) -> bool {
        false
    }
    fn run(&self, cx: &ScanCtx, _st: &mut ScanState, pt: &mut PointRun) {
        if cx.stopped() {
            return;
        }
        let ip = pt.ip;
        let rec = Recorder::default();
        let send = |payload: &str| -> Option<Vec<u8>> {
            if cx.stopped() {
                return None;
            }
            let new_req = inject_payload(&cx.req, ip, payload);
            rec.send(cx, payload, new_req.as_bytes())
        };
        if let Some(hit) = run_header_injection_check(&ip.value, send) {
            cx.report(vec![
                mk_point(
                    "HTTP response header injection",
                    "high",
                    "Certain",
                    &cx.entry,
                    ip,
                    format!(
                        "Payload {:?} produced the response header line {:?}.",
                        hit.payload, hit.injected_line
                    ),
                )
                .with_evidence(evidence([rec.last(&hit.payload)])),
            ]);
        } else if crate::scan_config::run_extra_checks(&cx.shared)
            && let Some(ev) = narrowed_crlf(cx, ip)
        {
            cx.report(vec![
                mk_point(
                    "HTTP response header injection",
                    "high",
                    "Firm",
                    &cx.entry,
                    ip,
                    "The application removes CR and LF from the value but then writes each character as its low byte: the characters U+560D and U+560A became a CR LF pair in the response headers, and the header line after them was set as a header, twice with different random names.".to_string(),
                )
                .with_evidence(ev),
            ]);
        }
        cx.progress();
    }
}

/// WebProbe extra for [`HeaderInjection`]: U+560D U+560A (UTF-8 encoded)
/// before a random header line. A server that strips CR/LF and then
/// narrows each character to its low byte turns them into CR LF. A hit
/// needs the random header among the response headers, twice.
fn narrowed_crlf(cx: &ScanCtx, ip: &InsertionPoint) -> Option<Vec<ScanEvidence>> {
    let mut ev = Vec::new();
    for _ in 0..2 {
        if cx.stopped() {
            return None;
        }
        let (name, value) = (format!("X-Wp{}", rnd_letters(6)), rnd_letters(10));
        let payload = format!("{}\u{560D}\u{560A}{name}: {value}", ip.value);
        let raw = crate::scan::insertion::inject_payload_bytes(&cx.req, ip, payload.as_bytes());
        let resp = cx.send(&raw)?;
        let set = util::get_header(&util::parse_http(&resp).headers, &name)
            .is_some_and(|v| v.trim() == value);
        if !set {
            return None;
        }
        ev.push(ScanEvidence::new(&raw, Some(&resp)));
    }
    Some(ev)
}

/// Open redirection, Burp's own flow (burp.Zuag).
pub struct OpenRedirect;

impl PointCheck for OpenRedirect {
    fn id(&self) -> &'static str {
        "active.open-redirection"
    }
    fn issue(&self) -> &'static str {
        "Open redirection (reflected)"
    }
    /// burp.Zuag has no applicability test: every kind; not server-side.
    fn applies_to(&self, ip: &InsertionPoint) -> bool {
        match &ip.kind {
            IpKind::Query
            | IpKind::Body
            | IpKind::Json(_)
            | IpKind::GraphqlArg { .. }
            | IpKind::Multipart { .. }
            | IpKind::MultipartFilename { .. }
            | IpKind::Cookie
            | IpKind::Header
            | IpKind::PathFolder(_)
            | IpKind::PathFilename(_)
            | IpKind::EntireBody
            | IpKind::XmlParam { .. }
            | IpKind::XmlTag { .. }
            | IpKind::XmlAttr { .. }
            | IpKind::ParamName(_)
            | IpKind::Base64 { .. }
            | IpKind::Extension(_) => true,
        }
    }
    fn server_side(&self) -> bool {
        false
    }
    fn run(&self, cx: &ScanCtx, _st: &mut ScanState, pt: &mut PointRun) {
        if cx.stopped() {
            return;
        }
        let ip = pt.ip;
        let rec = Recorder::default();
        let send = |payload: &str| -> Option<Vec<u8>> {
            if cx.stopped() {
                return None;
            }
            let new_req = inject_payload(&cx.req, ip, payload);
            rec.send(cx, payload, new_req.as_bytes())
        };
        if let Some(hit) = run_open_redirect_check(&ip.decoded_value(), cx.settings.speed, send) {
            cx.report(vec![
                mk_point(
                    "Open redirection (reflected)",
                    "low",
                    "Certain",
                    &cx.entry,
                    ip,
                    format!(
                        "Payload {:?} made the response redirect to {:?}.",
                        hit.payload, hit.target
                    ),
                )
                .with_evidence(evidence([rec.last(&hit.payload)])),
            ]);
        }
        cx.progress();
    }
}

/// Error-based SQL injection, Burp's own flow (burp.Zppj.ZE). One SQL
/// injection issue per insertion point: once this reports, the boolean test
/// is not run (live 52685, lab /user: only the "general error" issue).
/// Its send closure does not look at the stop flag (unchanged).
pub struct SqlErrorInjection;

impl PointCheck for SqlErrorInjection {
    fn id(&self) -> &'static str {
        "active.sql-injection-error"
    }
    fn issue(&self) -> &'static str {
        "SQL injection"
    }
    /// burp.Zg_c / Zppj: no point-type rule; Zppj returns before probing a point on the server-side skip list.
    fn applies_to(&self, ip: &InsertionPoint) -> bool {
        match &ip.kind {
            IpKind::Query
            | IpKind::Body
            | IpKind::Json(_)
            | IpKind::GraphqlArg { .. }
            | IpKind::Multipart { .. }
            | IpKind::MultipartFilename { .. }
            | IpKind::Cookie
            | IpKind::Header
            | IpKind::PathFolder(_)
            | IpKind::PathFilename(_)
            | IpKind::EntireBody
            | IpKind::XmlParam { .. }
            | IpKind::XmlTag { .. }
            | IpKind::XmlAttr { .. }
            | IpKind::ParamName(_)
            | IpKind::Base64 { .. }
            | IpKind::Extension(_) => true,
        }
    }
    fn server_side(&self) -> bool {
        true
    }
    fn run(&self, cx: &ScanCtx, st: &mut ScanState, pt: &mut PointRun) {
        if cx.stopped() {
            return;
        }
        // #2223: out of band first, as it needs nothing from the answer.
        sql_collaborator::probe(cx, st, pt);
        let ip = pt.ip;
        let rec = Recorder::default();
        let send = |payload: &str| -> Option<String> {
            let new_req = inject_payload(&cx.req, ip, payload);
            let resp = rec.send(cx, payload, new_req.as_bytes())?;
            Some(String::from_utf8_lossy(&resp).into_owned())
        };
        let baseline_full = String::from_utf8_lossy(&cx.baseline.raw).into_owned();
        let hit = run_sql_error_check(&ip.value, &baseline_full, cx.settings.speed, send);
        // #2183: an XPath exception is the XPath check's finding. The quote
        // breaks out of an XPath string there, not out of SQL, and the other
        // SQL tests would read the same expression as theirs. A shell that
        // misses a closing quote read the value as part of its command.
        let general = |test: &dyn Fn(&[u8], &[u8]) -> bool| {
            hit.as_ref().is_some_and(|hit| {
                let answer = rec.last(&hit.payload).and_then(|e| e.response);
                let (_, base) = status_body(&cx.baseline.raw);
                hit.database == "General" && answer.is_some_and(|r| test(status_body(&r).1, base))
            })
        };
        if general(&|body, base| xpath_error_in(body, base).is_some()) {
            pt.sqli_reported = true;
        } else if let Some(hit) = &hit
            && general(&shell_quote_error_in)
        {
            pt.sqli_reported = true;
            if hit.confirmed && !pt.cmd_reported {
                pt.cmd_reported = true;
                let i = mk_point(
                    "OS command injection",
                    "high",
                    "Firm",
                    &cx.entry,
                    ip,
                    format!(
                        "A single quote was submitted in the {}, and a command shell answered that a quoted string is not closed. Two single quotes were then submitted and the error message disappeared. The shell reads the value as part of its command line, so a command placed in it would run. No injected command was seen to run: its output may not be shown, or the application may filter commands.",
                        ip.describe()
                    ),
                );
                cx.report(vec![i.with_evidence(evidence([
                    rec.last(&hit.payload),
                    rec.next_after(&hit.payload),
                ]))]);
            }
        } else if let Some(hit) = hit {
            // burp.Zh6 issue text: flag 32 (database error) / 64 (general error).
            let general = hit.database == "General";
            // The point as Burp names it (burp.Zsg0.Zj): "<b>q</b> parameter",
            // "<b>sid</b> cookie", "request body", ...
            let text = format!(
                "The {} appears to be vulnerable to SQL injection attacks. {} submitted in the {}, and a {} error message was returned.{} You should review the contents of the error message, and the application's handling of other input, to confirm whether a vulnerability is present.",
                ip.describe_short(true),
                hit.said[0],
                ip.describe_short(false),
                if general { "general" } else { "database" },
                hit.gone(),
            );
            let mut i = mk("high", "SQL injection", &cx.entry, text);
            i.confidence = if general {
                "Tentative".into()
            } else if hit.confirmed {
                "Certain".into()
            } else {
                "Firm".into()
            };
            cx.report(vec![i.with_evidence(evidence([
                rec.last(&hit.payload),
                rec.next_after(&hit.payload),
            ]))]);
            pt.sqli_reported = true;
        } else if crate::scan_config::run_extra_checks(&cx.shared) && !cx.stopped() {
            // WebProbe extra: an error page that prints the failing SQL
            // statement with the submitted value inside it.
            let rand = || random_alnum(8);
            let mut shown = None;
            for _ in 0..2 {
                let payload = format!("{}zq{}", ip.value, rand());
                let Some(body) = send(&payload) else { break };
                match sql_statement_with(&body, &payload) {
                    Some(line) => {
                        shown.get_or_insert((payload, line));
                    }
                    _ => {
                        shown = None;
                        break;
                    }
                }
            }
            if let Some((payload, line)) = shown {
                let text = format!(
                    "The {} appears to be vulnerable to SQL injection attacks. The value {} was submitted in the {}, and the response printed an SQL statement that holds it as literal text: <b>{}</b>. The value is placed into the statement rather than bound as a parameter. You should review the application's handling of this input to confirm whether a vulnerability is present.",
                    ip.describe_short(true),
                    util::html_encode(&payload),
                    ip.describe_short(false),
                    util::html_encode(&line),
                );
                let mut i = mk("high", "SQL injection", &cx.entry, text);
                i.confidence = "Tentative".into();
                cx.report(vec![i.with_evidence(evidence([rec.last(&payload)]))]);
                pt.sqli_reported = true;
            }
        }
        cx.progress();
    }
}

fn random_alnum(n: usize) -> String {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    (0..n)
        .map(|_| (b'a' + rng.gen_range(0..26)) as char)
        .collect()
}

/// The first response line that reads as an SQL statement (a SELECT, INSERT,
/// UPDATE or DELETE keyword followed by FROM, INTO, SET or WHERE) and holds
/// `value` after the keyword. A value among the parameters listed behind the
/// statement (SQLAlchemy, TypeORM and Doctrine print them) was bound.
pub(crate) fn sql_statement_with(body: &str, value: &str) -> Option<String> {
    if value.is_empty() {
        return None;
    }
    let lower_value = value.to_ascii_lowercase();
    body.lines().find_map(|line| {
        let l = line.to_ascii_lowercase();
        let kw = ["select ", "insert ", "update ", "delete "]
            .iter()
            .filter_map(|k| l.find(k))
            .min()?;
        let rest = &l[kw..];
        let clause = [" from ", " into ", " set ", " where "]
            .iter()
            .filter_map(|k| rest.find(k))
            .min()?;
        before_bound_values(&rest[clause..])
            .contains(&lower_value)
            .then(|| line.trim().chars().take(300).collect())
    })
}

/// `statement`, in lower case, up to a list of the values bound to it:
/// `[parameters: (`, `"parameters":[`, `with params [`, `bindings: [`.
fn before_bound_values(statement: &str) -> &str {
    let lists = |word: &str| {
        statement.match_indices(word).find_map(|(at, _)| {
            let own_word = !statement[..at].ends_with(|c: char| c.is_alphanumeric() || c == '_');
            let next = statement[at + word.len()..]
                .trim_start_matches(|c: char| c.is_whitespace() || matches!(c, '"' | '\\'));
            let list = next.starts_with('[') || next.starts_with(':') && !next.starts_with("::");
            (own_word && list).then_some(at)
        })
    };
    let end = ["parameters", "params", "bindings"]
        .iter()
        .filter_map(|word| lists(word))
        .min();
    &statement[..end.unwrap_or(statement.len())]
}

/// Boolean SQL injection, Burp's own payloads (burp.Zppj). Skipped (one
/// progress unit) when the error-based check already reported this point.
pub struct SqlBooleanInjection;

impl PointCheck for SqlBooleanInjection {
    fn id(&self) -> &'static str {
        "active.sql-injection-boolean"
    }
    fn issue(&self) -> &'static str {
        "SQL injection"
    }
    /// burp.Zg_c / Zppj: as SqlErrorInjection.
    fn applies_to(&self, ip: &InsertionPoint) -> bool {
        match &ip.kind {
            IpKind::Query
            | IpKind::Body
            | IpKind::Json(_)
            | IpKind::GraphqlArg { .. }
            | IpKind::Multipart { .. }
            | IpKind::MultipartFilename { .. }
            | IpKind::Cookie
            | IpKind::Header
            | IpKind::PathFolder(_)
            | IpKind::PathFilename(_)
            | IpKind::EntireBody
            | IpKind::XmlParam { .. }
            | IpKind::XmlTag { .. }
            | IpKind::XmlAttr { .. }
            | IpKind::ParamName(_)
            | IpKind::Base64 { .. }
            | IpKind::Extension(_) => true,
        }
    }
    fn server_side(&self) -> bool {
        true
    }
    fn run(&self, cx: &ScanCtx, _st: &mut ScanState, pt: &mut PointRun) {
        if pt.sqli_reported {
            cx.progress();
            return;
        }
        if cx.stopped() || cx.baseline.raw.is_empty() {
            return;
        }
        let ip = pt.ip;
        let accuracy = cx.settings.accuracy;
        let rec = Recorder::default();
        let send = |payload: &str| -> Option<Vec<u8>> {
            if cx.stopped() {
                return None;
            }
            let new_req = inject_payload(&cx.req, ip, payload);
            rec.send(cx, payload, new_req.as_bytes())
        };
        if let Some(hit) = run_sql_boolean_check(
            &ip.value,
            &cx.baseline.raw,
            cx.settings.speed,
            accuracy,
            send,
        ) {
            pt.sqli_reported = true;
            // `' or '1'='1` is XPath as well. `true()` is not SQL.
            let pairs = xpath_follow_up_pairs(&ip.value);
            let xpath = XPathInjection::boolean_issue(cx, ip, None, &pairs, "Firm");
            if let Some(issue) = xpath {
                pt.xpath_reported = true;
                if cx.runs(XPathInjection.issue()) {
                    cx.report(vec![issue]);
                }
                cx.progress();
                return;
            }
            cx.report(vec![mk_point(
                "SQL injection",
                "high",
                "Tentative",
                &cx.entry,
                ip,
                format!(
                    "True condition {:?} and false condition {:?} produced consistently different responses over {} rounds (attributes: {:?}).",
                    hit.positive,
                    hit.negative,
                    accuracy.rounds(),
                    hit.attributes
                ),
            )
            .with_evidence(evidence([rec.last(&hit.positive), rec.last(&hit.negative)]))]);
        }
        cx.progress();
    }
}

/// XML injection, Collaborator half of burp.Zp7s (Zsrh over Ze_f then
/// Zbiw); Zp7s.Zw runs it before the error-based half. Each id is
/// registered so the UI matcher raises "XML injection" (medium, certain:
/// Zc3f -> Zuzl -> Zp9s.ZC) on its DNS interaction.
pub struct XmlInjectionOob;

impl PointCheck for XmlInjectionOob {
    fn id(&self) -> &'static str {
        "active.xml-injection-collaborator"
    }
    fn issue(&self) -> &'static str {
        "XML injection"
    }
    /// burp.Zp7s.Zh: not on headers or parameter names; server-side.
    fn applies_to(&self, ip: &InsertionPoint) -> bool {
        match &ip.kind {
            // burp.Zp7s.Zh: Zxmw.Zl lists HEADER and the parameter-name kinds.
            IpKind::Header | IpKind::ParamName(_) => false,
            IpKind::Query
            | IpKind::Body
            | IpKind::Json(_)
            | IpKind::GraphqlArg { .. }
            | IpKind::Multipart { .. }
            | IpKind::MultipartFilename { .. }
            | IpKind::Cookie
            | IpKind::PathFolder(_)
            | IpKind::PathFilename(_)
            | IpKind::EntireBody
            | IpKind::XmlParam { .. }
            | IpKind::XmlTag { .. }
            | IpKind::XmlAttr { .. }
            | IpKind::Base64 { .. }
            | IpKind::Extension(_) => true,
        }
    }
    fn server_side(&self) -> bool {
        true
    }
    fn run(&self, cx: &ScanCtx, st: &mut ScanState, pt: &mut PointRun) {
        let (idx, ip) = (pt.idx, pt.ip);
        let name = &ip.name;
        let xsd = oob_slot(&cx.oob, idx, name, "xsd", &mut st.oob_used)
            .map(|(_, t, h)| (t.clone(), h.clone()));
        let xi = oob_slot(&cx.oob, idx, name, "xi", &mut st.oob_used)
            .map(|(_, t, h)| (t.clone(), h.clone()));
        if (xsd.is_some() || xi.is_some()) && !cx.stopped() {
            let rec = Recorder::default();
            let send = |payload: &str| -> Option<Vec<u8>> {
                rec.send(cx, payload, inject_payload(&cx.req, ip, payload).as_bytes())
            };
            let sent = active_checks::run_xml_oob_check(
                &ip.kind,
                &ip.value,
                xsd.as_ref().map(|(t, h)| (t.as_str(), h.as_str())),
                xi.as_ref().map(|(t, h)| (t.as_str(), h.as_str())),
                send,
            );
            for (token, payload) in sent {
                let issue = mk_point(
                    "XML injection",
                    "medium",
                    "Certain",
                    &cx.entry,
                    ip,
                    format!("The payload {payload} replaced the value; an XML parser that resolves it contacts the Collaborator id {token}."),
                )
                .with_evidence(evidence([rec.last(&payload)]));
                cx.shared.oob.register(token, Some("DNS"), issue);
            }
            cx.progress();
        }
    }
}

/// XML injection, error-based half of burp.Zp7s. Zp7s.Zh refuses HTTP header
/// points (Zxmw.Zl: HEADER and the parameter-name kinds).
pub struct XmlInjectionError;

impl PointCheck for XmlInjectionError {
    fn id(&self) -> &'static str {
        "active.xml-injection-error"
    }
    fn issue(&self) -> &'static str {
        "XML injection"
    }
    /// burp.Zp7s.Zh: not on headers or parameter names (Zxmw.Zl); server-side.
    fn applies_to(&self, ip: &InsertionPoint) -> bool {
        match &ip.kind {
            // Zxmw.Zl: HEADER and the parameter-name kinds.
            IpKind::Header | IpKind::ParamName(_) => false,
            IpKind::Query
            | IpKind::Body
            | IpKind::Json(_)
            | IpKind::GraphqlArg { .. }
            | IpKind::Multipart { .. }
            | IpKind::MultipartFilename { .. }
            | IpKind::Cookie
            | IpKind::PathFolder(_)
            | IpKind::PathFilename(_)
            | IpKind::EntireBody
            | IpKind::XmlParam { .. }
            | IpKind::XmlTag { .. }
            | IpKind::XmlAttr { .. }
            | IpKind::Base64 { .. }
            | IpKind::Extension(_) => true,
        }
    }
    fn server_side(&self) -> bool {
        true
    }
    fn run(&self, cx: &ScanCtx, _st: &mut ScanState, pt: &mut PointRun) {
        if cx.stopped() || cx.baseline.raw.is_empty() {
            return;
        }
        let ip = pt.ip;
        let rec = Recorder::default();
        let send_payload = |payload: &str| -> Option<Vec<u8>> {
            if cx.stopped() {
                return None;
            }
            let new_req = inject_payload(&cx.req, ip, payload);
            rec.send(cx, payload, new_req.as_bytes())
        };
        let send_base = || -> Option<Vec<u8>> { cx.send(cx.req.as_bytes()) };
        if let Some(markers) = run_xml_injection_check(
            &ip.value,
            &cx.baseline.raw,
            xml_injection_rounds(cx.settings.accuracy),
            send_payload,
            send_base,
        ) {
            cx.report(vec![mk_point(
                "XML injection",
                "medium",
                "Tentative",
                &cx.entry,
                ip,
                format!("The {} appears to be vulnerable to XML injection. The payload {XML_INJECTION_PAYLOAD} was appended to the value and XML/SOAP markers that were not in the original response appeared: {}.", ip.describe_short(false), markers.join(", ")),
            )
            .with_evidence(evidence([rec.last(&format!("{}{XML_INJECTION_PAYLOAD}", ip.value))]))]);
        } else if crate::scan_config::run_extra_checks(&cx.shared) {
            let send = |payload: &str| -> Option<Vec<u8>> {
                if cx.stopped() {
                    return None;
                }
                let new_req = inject_payload(&cx.req, ip, payload);
                rec.send(cx, payload, new_req.as_bytes())
            };
            if let Some(errors) =
                crate::scan::run_xml_parse_error_check(&ip.value, &cx.baseline.raw, send)
            {
                cx.report(vec![mk_point(
                    "XML injection",
                    "medium",
                    "Tentative",
                    &cx.entry,
                    ip,
                    format!("The {} appears to be vulnerable to XML injection. Appending {XML_INJECTION_PAYLOAD} to the value made the application return an XML parser error ({}) that the original response did not contain, twice, while appending the well-formed &amp;amp; did not. The value is probably placed into an XML document without escaping.", ip.describe_short(false), errors.join(", ")),
                )
                .with_evidence(evidence([rec.last(&format!("{}{XML_INJECTION_PAYLOAD}", ip.value))]))]);
            }
        }
        cx.progress();
    }
}

/// LDAP injection, Burp's own check (burp.Zwkf + Zmaq).
pub struct LdapInjection;

impl PointCheck for LdapInjection {
    fn id(&self) -> &'static str {
        "active.ldap-injection"
    }
    fn issue(&self) -> &'static str {
        "LDAP injection"
    }
    /// burp.Zwkf.Zh: no point-type rule; server-side.
    fn applies_to(&self, ip: &InsertionPoint) -> bool {
        match &ip.kind {
            IpKind::Query
            | IpKind::Body
            | IpKind::Json(_)
            | IpKind::GraphqlArg { .. }
            | IpKind::Multipart { .. }
            | IpKind::MultipartFilename { .. }
            | IpKind::Cookie
            | IpKind::Header
            | IpKind::PathFolder(_)
            | IpKind::PathFilename(_)
            | IpKind::EntireBody
            | IpKind::XmlParam { .. }
            | IpKind::XmlTag { .. }
            | IpKind::XmlAttr { .. }
            | IpKind::ParamName(_)
            | IpKind::Base64 { .. }
            | IpKind::Extension(_) => true,
        }
    }
    fn server_side(&self) -> bool {
        true
    }
    fn run(&self, cx: &ScanCtx, _st: &mut ScanState, pt: &mut PointRun) {
        if cx.stopped() || cx.baseline.raw.is_empty() {
            return;
        }
        let ip = pt.ip;
        let accuracy = cx.settings.accuracy;
        let rec = Recorder::default();
        let send = |payload: &str| -> Option<Vec<u8>> {
            if cx.stopped() {
                return None;
            }
            let new_req = inject_payload(&cx.req, ip, payload);
            rec.send(cx, payload, new_req.as_bytes())
        };
        if let Some(hit) = run_ldap_check(
            &ip.value,
            &cx.baseline.raw,
            cx.settings.speed,
            accuracy,
            send,
        ) {
            cx.report(vec![mk_point(
                "LDAP injection",
                "high",
                "Firm",
                &cx.entry,
                ip,
                format!(
                    "Always-true filter {:?} and always-false filter {:?} produced consistently different responses over {} rounds (attributes: {:?}).",
                    hit.positive,
                    hit.negative,
                    accuracy.rounds(),
                    hit.attributes
                ),
            )
            .with_evidence(evidence([rec.last(&hit.positive), rec.last(&hit.negative)]))]);
        }
        cx.progress();
    }
}

/// SMTP header injection, Burp's own check (burp.Zgcg/Zrok): two payloads
/// per parameter, each with its own Collaborator id; the response is not
/// inspected, an SMTP interaction for the id raises the issue
/// (scan::match_oob_interactions, kind SMTP).
pub struct SmtpHeaderInjection;

impl PointCheck for SmtpHeaderInjection {
    fn id(&self) -> &'static str {
        "active.smtp-header-injection"
    }
    fn issue(&self) -> &'static str {
        "SMTP header injection"
    }
    /// burp.Zgcg.Zh (Zw5k.Zy): not on URL path folders, nor on the User-Agent and Referer headers (names compared lower-cased); server-side.
    fn applies_to(&self, ip: &InsertionPoint) -> bool {
        match &ip.kind {
            IpKind::PathFolder(_) => false,
            IpKind::Header => {
                !ip.name.eq_ignore_ascii_case("user-agent")
                    && !ip.name.eq_ignore_ascii_case("referer")
            }
            IpKind::Query
            | IpKind::Body
            | IpKind::Json(_)
            | IpKind::GraphqlArg { .. }
            | IpKind::Multipart { .. }
            | IpKind::MultipartFilename { .. }
            | IpKind::Cookie
            | IpKind::PathFilename(_)
            | IpKind::EntireBody
            | IpKind::XmlParam { .. }
            | IpKind::XmlTag { .. }
            | IpKind::XmlAttr { .. }
            | IpKind::ParamName(_)
            | IpKind::Base64 { .. }
            | IpKind::Extension(_) => true,
        }
    }
    fn server_side(&self) -> bool {
        true
    }
    fn run(&self, cx: &ScanCtx, _st: &mut ScanState, pt: &mut PointRun) {
        let ip = pt.ip;
        let (name, value) = (&ip.name, &ip.value);
        if crate::scan_config::run_extra_checks(&cx.shared) {
            smtp_in_band(cx, ip);
        }
        let Some(plan) = cx.smtp.iter().find(|p| &p.param == name) else {
            return;
        };
        for (enclosed, (token, collab_host)) in [(false, &plan.simple), (true, &plan.enclosed)] {
            if cx.stopped() {
                break;
            }
            let (r3, r1) = {
                use rand::Rng;
                let mut rng = rand::thread_rng();
                let mut pick = |n: usize| {
                    (0..n)
                        .map(|_| rng.gen_range(b'a'..=b'z') as char)
                        .collect::<String>()
                };
                (pick(3), pick(1))
            };
            let payload = smtp_payload(value, enclosed, collab_host, &r3, &r1);
            let new_req = inject_payload(&cx.req, ip, &payload);
            let resp = cx.send(new_req.as_bytes());
            let issue = mk_point(
                "SMTP header injection",
                "medium",
                "Certain",
                &cx.entry,
                ip,
                format!("Payload appended a BCC header to user@{collab_host}; awaiting an SMTP interaction for id {token}."),
            )
            .with_evidence(vec![ScanEvidence::new(new_req.as_bytes(), resp.as_deref())]);
            cx.shared.oob.register(token.clone(), Some("SMTP"), issue);
        }
    }
}

/// WebProbe's in-band SMTP header injection probe (no Collaborator): a
/// line break and a `Bcc:` header naming an address at a `.invalid` domain.
/// A mailer that takes the header refuses the recipient, and the refusal
/// names the address in the answer. The same text with a space instead of
/// the line break must not bring the address back, nor may the baseline.
fn smtp_in_band(cx: &ScanCtx, ip: &InsertionPoint) {
    let rec = Recorder::default();
    let send = |payload: &str| -> Option<Vec<u8>> {
        if cx.stopped() {
            return None;
        }
        rec.send(cx, payload, inject_payload(&cx.req, ip, payload).as_bytes())
    };
    let shows = |resp: &[u8], needle: &str| {
        String::from_utf8_lossy(resp)
            .to_ascii_lowercase()
            .contains(needle)
    };
    for sep in ["\r\n", "\n"] {
        let local = rnd_letters(10).to_ascii_lowercase();
        let addr = format!("{local}@{}.invalid", rnd_letters(8).to_ascii_lowercase());
        if shows(&cx.baseline.raw, &local) {
            return;
        }
        let attack = format!("{}{sep}Bcc: {addr}", ip.value);
        let Some(resp) = send(&attack) else { return };
        // A mail server's refusal names the address, not the header we wrote:
        // that is the input echoed, as an error page does.
        let echoed = |resp: &[u8], local: &str| {
            echoes_the_header(&String::from_utf8_lossy(resp).to_ascii_lowercase(), local)
        };
        if !shows(&resp, &local) || echoed(&resp, &local) {
            continue;
        }
        let control = format!("{} Bcc: {addr}", ip.value);
        let Some(cresp) = send(&control) else { return };
        if shows(&cresp, &local) {
            return;
        }
        // Once more with a fresh address.
        let local2 = rnd_letters(10).to_ascii_lowercase();
        let addr2 = format!("{local2}@{}.invalid", rnd_letters(8).to_ascii_lowercase());
        let again = format!("{}{sep}Bcc: {addr2}", ip.value);
        let Some(resp2) = send(&again) else { return };
        if !shows(&resp2, &local2) || echoed(&resp2, &local2) {
            return;
        }
        let detail = format!(
            "The {} appears to be written into an email header without removing line breaks. A line break followed by <b>Bcc: {}</b> was appended to its value, and the response named that address, as a mail server refusing an extra recipient does. The same text with a space instead of the line break did not.",
            ip.describe_short(true),
            util::html_encode(&addr)
        );
        cx.report(vec![
            mk_point(
                "SMTP header injection",
                "medium",
                "Firm",
                &cx.entry,
                ip,
                detail,
            )
            .with_evidence(evidence([
                rec.last(&attack),
                rec.last(&control),
                rec.last(&again),
            ])),
        ]);
        return;
    }
}

/// Stored-echo pass (SCANNER_ACTIVE_CHECKS_STORED_INPUT / STORED_XSS /
/// STORED_DOM). Burp detects the stored variants by revisiting pages after
/// injection. Light-weight equivalent: once a point's probes are done,
/// re-fetch the original URL and classify any surviving marker of this or
/// any earlier point. A marker in a later response to the original URL was
/// persisted server-side and echoed where the attacker does not control the
/// input.
pub struct StoredEcho;

impl PointCheck for StoredEcho {
    fn id(&self) -> &'static str {
        "active.stored-echo"
    }
    fn issue(&self) -> &'static str {
        "Active probe: value of parameter appears stored"
    }
    /// WebProbe's own pass (no Burp class): every kind; not server-side.
    fn applies_to(&self, ip: &InsertionPoint) -> bool {
        match &ip.kind {
            IpKind::Query
            | IpKind::Body
            | IpKind::Json(_)
            | IpKind::GraphqlArg { .. }
            | IpKind::Multipart { .. }
            | IpKind::MultipartFilename { .. }
            | IpKind::Cookie
            | IpKind::Header
            | IpKind::PathFolder(_)
            | IpKind::PathFilename(_)
            | IpKind::EntireBody
            | IpKind::XmlParam { .. }
            | IpKind::XmlTag { .. }
            | IpKind::XmlAttr { .. }
            | IpKind::ParamName(_)
            | IpKind::Base64 { .. }
            | IpKind::Extension(_) => true,
        }
    }
    fn server_side(&self) -> bool {
        false
    }
    fn run(&self, cx: &ScanCtx, st: &mut ScanState, _pt: &mut PointRun) {
        if st.stored_markers.is_empty() || cx.stopped() {
            return;
        }
        let re_req = rebuild_with_path(&cx.req, &cx.parts.path);
        let resp = cx.send(re_req.as_bytes());
        if let Some(resp) = &resp {
            let rp = util::parse_http(resp);
            let rbody = String::from_utf8_lossy(&resp[rp.head_len.min(resp.len())..]);
            let ev = ScanEvidence::new(re_req.as_bytes(), Some(&resp[..]));
            let mut issues = Vec::new();
            for stored in &st.stored_markers {
                let StoredMarker {
                    parameter: pname,
                    point,
                    marker,
                } = stored;
                // Shown once, a marker is shown to every later point too.
                if let Some(kind) = stored_echo_hit(&rbody, marker)
                    && st.reported_markers.lock().insert(marker.clone())
                {
                    let sent_in = util::html_encode(point);
                    let (sev, title, detail) = match kind {
                        // Only plain canaries are tracked here: one
                        // inside a script tag is a stored DOM context,
                        // not proof of XSS (that is the breakout-based
                        // "Cross-site scripting (stored)" check).
                        "xss" | "dom" => (
                            "high",
                            format!(
                                "Active probe: stored DOM-based cross-site scripting via parameter {pname}"
                            ),
                            format!(
                                "Canary {marker}, sent in the {sent_in}, is now reflected into script data or an attribute value of the original URL's response."
                            ),
                        ),
                        _ => (
                            "medium",
                            format!("Active probe: value of parameter {pname} appears stored"),
                            format!(
                                "Marker {marker}, sent in the {sent_in}, shows up in a later response to the original URL."
                            ),
                        ),
                    };
                    let mut issue =
                        mk(sev, &title, &cx.entry, detail).with_evidence(vec![ev.clone()]);
                    issue.insertion_point = point.clone();
                    issues.push(issue);
                }
            }
            cx.report(issues);
        }
        cx.progress();
        cx.pace(50);
    }
}

#[cfg(test)]
mod bac_helper_tests {
    use super::*;

    #[test]
    fn strip_auth_headers_handles_non_ascii_names_without_panicking() {
        let raw = "GET / HTTP/1.1\r\nHost: h\r\n�name: v\r\néname: v\r\nCookie: s\r\n\r\n";
        let (out, removed) = strip_auth_headers(raw.as_bytes());
        assert_eq!(removed, ["Cookie"]);
        let out = String::from_utf8(out).unwrap();
        assert!(out.contains("�name: v"));
        assert!(out.contains("éname: v"));
    }

    #[test]
    fn strip_auth_headers_drops_cookie_authorization_and_x_headers_only() {
        let raw = b"POST /a?b=1 HTTP/1.1\r\nHost: h\r\nCookie: s=1\r\nAuthorization: Bearer t\r\nX-Csrf: c\r\nX-Requested-With: XMLHttpRequest\r\nAccept: */*\r\nContent-Length: 3\r\n\r\nabc";
        let (out, removed) = strip_auth_headers(raw);
        assert_eq!(removed, ["Cookie", "Authorization", "X-Csrf"]);
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("X-Requested-With: XMLHttpRequest\r\n"));
        assert!(text.contains("Host: h\r\n") && text.contains("Accept: */*\r\n"));
        assert!(!text.to_lowercase().contains("cookie"));
        assert!(text.ends_with("\r\n\r\nabc"), "body kept: {text:?}");
    }

    #[test]
    fn marker_then_strip_keeps_query_body_and_request_line_for_get_and_post() {
        use super::super::cache::with_query_param;
        let get = b"GET /p HTTP/1.1\r\nHost: h\r\nCookie: s=1\r\n\r\n";
        let (s, r) = strip_auth_headers(&with_query_param(get, "mk", "mk"));
        assert_eq!(r, ["Cookie"]);
        assert!(
            String::from_utf8(s)
                .unwrap()
                .starts_with("GET /p?mk=mk HTTP/1.1\r\n")
        );
        let post = b"POST /p?x=1 HTTP/1.1\r\nHost: h\r\nCookie: s=1\r\nContent-Length: 2\r\n\r\nhi";
        let (s, _) = strip_auth_headers(&with_query_param(post, "mk", "mk"));
        let s = String::from_utf8(s).unwrap();
        assert!(s.starts_with("POST /p?x=1&mk=mk HTTP/1.1\r\n"));
        assert!(s.ends_with("\r\n\r\nhi"));
        let trailing = b"GET /p? HTTP/1.1\r\nHost: h\r\n\r\n";
        assert!(
            String::from_utf8(with_query_param(trailing, "mk", "mk"))
                .unwrap()
                .starts_with("GET /p?mk=mk HTTP/1.1")
        );
    }

    #[test]
    fn json_node_count_and_page_title_follow_the_equivalence_metric() {
        assert_eq!(json_node_count(br#"{"a":[1,2],"b":{"c":null}}"#), 6);
        assert_eq!(json_node_count(b"<html>"), 0);
        assert_eq!(
            page_title(b"<HTML><head><TITLE> Acct </TITLE></head>"),
            "Acct"
        );
        assert_eq!(page_title(b"no title here"), "");
    }
}

#[cfg(test)]
mod file_name_value_tests {
    #[test]
    fn file_names_are_recognised() {
        assert!(super::file_name_value("owl.jpg"));
        assert!(super::file_name_value("report.pdf"));
        assert!(!super::file_name_value("seed"));
        assert!(!super::file_name_value(".htaccess"));
        assert!(!super::file_name_value("a.b c"));
        assert!(!super::file_name_value("archive.backup1"));
    }
}

#[cfg(test)]
mod sql_statement_with_tests {
    use super::sql_statement_with;

    #[test]
    fn a_printed_statement_holding_the_value_is_recognised() {
        let body = "ERROR:  invalid input syntax for type integer: \"1zqab\"\nSTATEMENT:  SELECT name FROM vehicles WHERE id = '1zqab'\n";
        assert!(sql_statement_with(body, "1zqab").is_some());
        let bound = "ERROR:  invalid input syntax for type integer: \"1zqab\"\nSTATEMENT:  SELECT name FROM vehicles WHERE id = $1\n";
        assert!(sql_statement_with(bound, "1zqab").is_none());
        assert!(sql_statement_with("Please select 1zqab from the list", "1zqab").is_none());
        assert!(sql_statement_with("You searched for 1zqab", "1zqab").is_none());
    }

    #[test]
    fn a_value_listed_as_bound_to_the_statement_is_not_part_of_it() {
        for bound in [
            // SQLAlchemy in a JSON string.
            r#"{"message":"UNIQUE constraint failed: users.email\n[SQL: INSERT INTO users (username, email) VALUES (?, ?)]\n[parameters: ('1zqab', 'a')]"}"#,
            // TypeORM.
            r#"{"query":"INSERT INTO users(name) VALUES ($1)","parameters":["1zqab"]}"#,
            // Doctrine.
            r#"An exception occurred while executing 'INSERT INTO users (name) VALUES (?)' with params ["1zqab"]:"#,
        ] {
            assert!(sql_statement_with(bound, "1zqab").is_none(), "{bound}");
        }
        for literal in [
            r#"{"message":"syntax error\n[SQL: SELECT id FROM pastes WHERE title = '1zqab' LIMIT ?]\n[parameters: (1, 0)]"}"#,
            "SELECT id FROM jobs WHERE params::text = '1zqab'",
            "INSERT INTO parameters (name) VALUES ('1zqab')",
        ] {
            assert!(sql_statement_with(literal, "1zqab").is_some(), "{literal}");
        }
    }
}
