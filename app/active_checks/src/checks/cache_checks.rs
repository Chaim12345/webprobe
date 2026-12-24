//! Web cache poisoning and deception probes (R-10), using in-band canaries
//! and clean retrieval rather than response timing.

use super::*;

fn contains(resp: &[u8], canary: &str) -> bool {
    find_sub(resp, canary.as_bytes())
}

fn cacheable(resp: &[u8]) -> bool {
    let parts = util::parse_http(resp);
    let control = util::get_header(&parts.headers, "Cache-Control")
        .unwrap_or_default()
        .to_ascii_lowercase();
    // A shared cache must not store these (RFC 9111 5.2.2.3 / 5.2.2.7), so
    // they never make a response cacheable for poisoning or deception.
    if control.contains("no-store") || control.contains("private") {
        return false;
    }
    // A lifetime of zero, or no-cache, means a cache may keep the response
    // but must ask the origin again before every reuse (RFC 9111 5.2.2.4,
    // 4.2.4): nothing is served from it. The shared-cache lifetime wins
    // over the general one.
    let lifetime = |name: &str| {
        control.split(',').find_map(|d| {
            let (k, v) = d.trim().split_once('=')?;
            (k.trim() == name).then(|| v.trim().trim_matches('"').parse::<u64>().ok())?
        })
    };
    match lifetime("s-maxage").or_else(|| lifetime("max-age")) {
        Some(0) => return false,
        Some(_) => return true,
        None => {}
    }
    if control.split(',').any(|d| d.trim().starts_with("no-cache")) {
        return false;
    }
    if ["immutable", "public"]
        .iter()
        .any(|token| control.contains(token))
    {
        return true;
    }
    if util::get_header(&parts.headers, "Age").is_some_and(|v| v.trim().parse::<u64>().is_ok()) {
        return true;
    }
    [
        "X-Cache",
        "CF-Cache-Status",
        "CDN-Cache-Status",
        "X-CDN-Cache-Status",
    ]
    .iter()
    .any(|name| {
        util::get_header(&parts.headers, name).is_some_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "hit" | "hit from cloudfront" | "cached"
            )
        })
    })
}

/// Preserve the base request while replacing its target with a GET path.
fn host_request_raw(base: &[u8], path: &str) -> Vec<u8> {
    let parts = util::parse_http(base);
    let mut out = format!("GET {path} HTTP/1.1\r\n");
    for (name, value) in &parts.headers {
        if !matches!(
            name.to_ascii_lowercase().as_str(),
            "content-length" | "content-type" | "transfer-encoding"
        ) {
            out.push_str(&format!("{name}: {value}\r\n"));
        }
    }
    out.push_str("\r\n");
    out.into_bytes()
}

/// Repeat the dynamic baseline twice, then try each static-looking path in
/// turn. The bodies and status must stay at the baseline while a
/// cacheability signal appears. The baseline is confirmed once for all the
/// paths: it does not change between them (RV-17: it used to be repeated
/// for each path, 16 identical requests per item where 2 do). Returns the
/// index of the path that hit and its evidence.
///
/// A baseline that is itself cacheable is still probed: a cache that
/// stores the dynamic page under a static-looking path serves it to anyone
/// who opens that path. The caller rates that finding lower.
fn deception_probe(
    base_req: &[u8],
    base_resp: &[u8],
    method: &str,
    attack_paths: &[String],
    stopped: impl Fn() -> bool,
    send: &mut impl FnMut(&[u8]) -> Option<Vec<u8>>,
) -> Option<(usize, Vec<ScanEvidence>)> {
    if status_body(base_resp).0 != 200 {
        return None;
    }
    let (_, base_body) = status_body(base_resp);
    for _ in 0..2 {
        let resp = send(base_req)?;
        let (status, body) = status_body(&resp);
        if status != 200 || body != base_body {
            return None;
        }
    }
    for (i, attack_path) in attack_paths.iter().enumerate() {
        if stopped() {
            return None;
        }
        if let Some(evidence) = deception_attack(base_req, base_body, method, attack_path, send) {
            return Some((i, evidence));
        }
    }
    None
}

/// One static-looking path, sent three times: every answer must be the
/// baseline's, and at least one must look cacheable.
fn deception_attack(
    base_req: &[u8],
    base_body: &[u8],
    method: &str,
    attack_path: &str,
    send: &mut impl FnMut(&[u8]) -> Option<Vec<u8>>,
) -> Option<Vec<ScanEvidence>> {
    let attack = host_request_raw(base_req, attack_path);
    let method_attack = if method.eq_ignore_ascii_case("GET") {
        attack
    } else {
        let mut head = attack;
        head[..4].copy_from_slice(b"HEAD");
        head
    };
    let mut evidence = Vec::new();
    let mut saw_cache = false;
    for _ in 0..3 {
        let resp = send(&method_attack)?;
        let (status, body) = status_body(&resp);
        if status != 200 || body != base_body {
            return None;
        }
        saw_cache |= cacheable(&resp);
        evidence.push(ScanEvidence::new(&method_attack, Some(&resp)));
    }
    saw_cache.then_some(evidence)
}

/// Burp's cache buster for the override-header probes, burp.Zsm7.Ze: a URL
/// parameter named by a fresh random 10-character string with value `1`.
/// Every probe, prime, retrieval and control carries one (the control a
/// fresh one), so no cache entry a real user hits is touched. Burp's random
/// alphabet lives in an undecompiled net.portswigger class; lowercase
/// letters here.
fn cache_buster() -> String {
    rnd_letters(10).to_ascii_lowercase()
}

/// `raw` with `name=value` appended to the request-target query string.
pub(super) fn with_query_param(raw: &[u8], name: &str, value: &str) -> Vec<u8> {
    let end = raw
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(raw.len());
    let line = String::from_utf8_lossy(&raw[..end]).into_owned();
    let mut it = line.splitn(3, ' ');
    let (Some(method), Some(target), Some(version)) = (it.next(), it.next(), it.next()) else {
        return raw.to_vec();
    };
    let sep = match target.find('?') {
        None => "?",
        Some(_) if target.ends_with('?') || target.ends_with('&') => "",
        Some(_) => "&",
    };
    let mut out = format!("{method} {target}{sep}{name}={value} {version}").into_bytes();
    out.extend_from_slice(&raw[end..]);
    out
}

/// The response headers Burp takes as a sign of a cache in front of the
/// application (burp.Zg1g.Zo; Zw6o.Zc matches `name:` prefixes, Zw6o.ZT a
/// header value equal to hit/miss).
const CACHE_HEADERS: [&str; 9] = [
    "Age",
    "X-Cache",
    "Cache",
    "X-Cache-Hits",
    "X-Varnish-Cache",
    "X-Drupal-Cache",
    "X-Varnish",
    "CF-Cache-Status",
    "CF-RAY",
];

pub(super) fn shows_cache(resp: &[u8]) -> bool {
    let parts = util::parse_http(resp);
    parts.headers.iter().any(|(n, v)| {
        CACHE_HEADERS.iter().any(|h| n.eq_ignore_ascii_case(h))
            || ["hit", "miss"]
                .iter()
                .any(|t| v.trim().eq_ignore_ascii_case(t))
    })
}

/// Burp's two override families (burp.Zp22): 0 = URL override (Zfkb), 1 =
/// Host override (Zfki). Each sends its headers together in one request.
#[derive(Clone, Copy, PartialEq)]
enum Override {
    Url,
    Host,
}

impl Override {
    fn label(self) -> &'static str {
        match self {
            Override::Url => "URL",
            Override::Host => "Host header",
        }
    }
    fn names(self) -> &'static [&'static str] {
        match self {
            Override::Url => &["X-Original-URL", "X-Rewrite-URL"],
            Override::Host => &["X-Forwarded-Host", "X-Host", "X-Forwarded-Server"],
        }
    }
    /// Zfkb.Ze / Zfki.Zp: the canary-bearing values.
    fn probe(self, canary: &str, base_status: u16) -> Vec<(&'static str, String)> {
        let v = match self {
            Override::Url if base_status == 404 => format!("/?{canary}=1"),
            Override::Url => format!("/{canary}?{canary}=1"),
            Override::Host => format!("{canary}.example.com"),
        };
        self.names().iter().map(|n| (*n, v.clone())).collect()
    }
    /// Zfkb.ZM / Zfki.ZO: the headers pointing at the real target (Zfki
    /// sends them only at Normal accuracy, otherwise none).
    fn control(self, cx: &ScanCtx) -> Vec<(&'static str, String)> {
        let v = match self {
            Override::Url => cx.entry.path.clone(),
            Override::Host if cx.settings.accuracy == webprobe_variations::Accuracy::Normal => {
                if cx.host_hdr.is_empty() {
                    cx.host.clone()
                } else {
                    cx.host_hdr.clone()
                }
            }
            Override::Host => return Vec::new(),
        };
        self.names().iter().map(|n| (*n, v.clone())).collect()
    }
}

fn headers_text(headers: &[(&str, String)]) -> String {
    headers
        .iter()
        .map(|(n, v)| format!("{n}: {v}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Base request + cache buster + headers (burp.Zhuw.Zs).
fn busted(base: &[u8], buster: &str, headers: &[(&str, String)]) -> Vec<u8> {
    let mut raw = with_query_param(base, buster, "1");
    for (n, v) in headers {
        raw = webprobe_support::util::replace_or_add_header(&raw, n, v);
    }
    raw
}

/// One override probe (burp.Zw6n / Zw6_): reflected = the canary is in
/// the response and none of the header names are.
struct OverrideProbe {
    kind: Override,
    canary: String,
    buster: String,
    headers: Vec<(&'static str, String)>,
    req: Vec<u8>,
    resp: Vec<u8>,
    reflected: bool,
}

fn send_override_probe(
    kind: Override,
    base: &[u8],
    base_status: u16,
    send: &mut impl FnMut(&[u8]) -> Option<Vec<u8>>,
) -> Option<OverrideProbe> {
    let canary = rnd_letters(10).to_ascii_lowercase();
    let buster = cache_buster();
    let headers = kind.probe(&canary, base_status);
    let req = busted(base, &buster, &headers);
    let resp = send(&req)?;
    let lower = String::from_utf8_lossy(&resp).to_ascii_lowercase();
    let reflected = contains(&resp, &canary)
        && !kind
            .names()
            .iter()
            .any(|n| lower.contains(&n.to_ascii_lowercase()));
    Some(OverrideProbe {
        kind,
        canary,
        buster,
        headers,
        req,
        resp,
        reflected,
    })
}

/// burp.Zg1g.Zf: prime the probe's cache key, retrieve it without the
/// headers, and confirm with a fresh-buster control. `primes` is Zg1g.Zo.
/// Returns the clean retrieval when the cache served the poisoned answer.
fn confirm_poisoning(
    probe: &OverrideProbe,
    base: &[u8],
    base_status: u16,
    primes: usize,
    send: &mut impl FnMut(&[u8]) -> Option<Vec<u8>>,
) -> Option<(Vec<u8>, Vec<u8>)> {
    for _ in 0..primes {
        send(&probe.req)?;
    }
    let clean_req = busted(base, &probe.buster, &[]);
    let clean = send(&clean_req)?;
    let (clean_status, _) = status_body(&clean);
    let served = if probe.reflected {
        contains(&clean, &probe.canary)
    } else {
        clean_status != base_status
    };
    if !served {
        return None;
    }
    let control = send(&busted(base, &cache_buster(), &[]))?;
    if status_body(&control).0 != base_status || contains(&control, &probe.canary) {
        return None;
    }
    Some((clean_req, clean))
}

/// Zg1g.Zo: 1/3/5 by audit speed, doubled when the probe's response shows
/// a cache, less one (the probe itself was the first send).
fn prime_count(speed: ScanSpeed, resp: &[u8]) -> usize {
    let n = match speed {
        ScanSpeed::Fast => 1,
        ScanSpeed::Normal => 3,
        ScanSpeed::Thorough => 5,
    };
    if shows_cache(resp) { n * 2 - 1 } else { n - 1 }
}

/// Web cache poisoning through override headers, burp.Zp22 -> Zg0y.ZN
/// (driver), Zfkb/Zfki (probes), Zg1g.Zf (confirmation), Zusn.ZS (issue:
/// High; Certain when the canary was reflected, Tentative when only the
/// status code changed), plus the Request URL override issue Burp raises
/// from the same probes (Zegi.Zo: Information; Firm reflected, Tentative
/// status). Reflection alone never reports web cache poisoning: that needs
/// the clean, header-less retrieval to return the poisoned response.
/// Not ported: Burp's Collaborator variant of the Host probe (Zeo0), the
/// unkeyed utm_content / Host / port / parameter / fat-GET probes (Zsz5,
/// Zgux).
pub struct WebCachePoisoning;

const URL_OVERRIDE: &str = "Request URL override";

fn known_overrides() -> &'static webprobe_support::sync::Mutex<std::collections::HashSet<String>> {
    static S: std::sync::OnceLock<
        webprobe_support::sync::Mutex<std::collections::HashSet<String>>,
    > = std::sync::OnceLock::new();
    S.get_or_init(Default::default)
}

impl WebCachePoisoning {
    fn report_override(
        &self,
        cx: &ScanCtx,
        probe: &OverrideProbe,
        base_status: u16,
        control: Option<(&[u8], &[u8])>,
    ) {
        if !cx.runs(URL_OVERRIDE) {
            return;
        }
        let tail = if probe.reflected {
            "A value from these headers was reflected in the response, showing that a header was processed.".to_string()
        } else {
            format!(
                "This changed the status code from {} to {}, suggesting that the header was processed.",
                base_status,
                status_body(&probe.resp).0
            )
        };
        let detail = format!(
            "The application appears to support the use of a custom HTTP header to override the {}.<br><br>WebProbe added the following headers to the request:<br><br>{}<br><br>{tail}",
            probe.kind.label(),
            util::html_encode(&headers_text(&probe.headers)).replace('\n', "<br>")
        );
        let mut ev = vec![ScanEvidence::new(&probe.req, Some(&probe.resp))];
        if let Some((rq, rs)) = control {
            ev.push(ScanEvidence::new(rq, Some(rs)));
        }
        let mut i = mk("info", URL_OVERRIDE, &cx.entry, detail).with_evidence(ev);
        i.confidence = if probe.reflected { "Firm" } else { "Tentative" }.into();
        cx.report(vec![i]);
    }

    fn try_poison(&self, cx: &ScanCtx, probe: &OverrideProbe, base_status: u16) -> bool {
        if !cx.runs(self.issue()) {
            return false;
        }
        let primes = prime_count(cx.settings.speed, &probe.resp);
        let mut send = |raw: &[u8]| burp_send(cx, raw);
        let Some((clean_req, clean)) =
            confirm_poisoning(probe, cx.req.as_bytes(), base_status, primes, &mut send)
        else {
            return false;
        };
        let result = if probe.reflected {
            format!(
                "This resulted in a response containing {}",
                util::html_encode(&probe.canary)
            )
        } else {
            format!(
                "This resulted in a response with a status code of {}",
                status_body(&probe.resp).0
            )
        };
        let detail = format!(
            "The application supports the use of a custom HTTP header to override the {}, and uses a cache that can be manipulated into saving responses that have been influenced by this header.<br><br>WebProbe added the following headers to the request:<br><br>{}<br><br>{result}. WebProbe then resent the request without these headers and got the same response, indicating that it had been cached.",
            probe.kind.label(),
            util::html_encode(&headers_text(&probe.headers)).replace('\n', "<br>")
        );
        let mut ev = Vec::new();
        if !probe.reflected {
            ev.push(ScanEvidence::new(cx.req.as_bytes(), Some(&cx.baseline.raw)));
        }
        ev.push(ScanEvidence::new(&probe.req, Some(&probe.resp)));
        ev.push(ScanEvidence::new(&clean_req, Some(&clean)));
        let mut i = mk("high", self.issue(), &cx.entry, detail).with_evidence(ev);
        i.confidence = if probe.reflected {
            "Certain"
        } else {
            "Tentative"
        }
        .into();
        cx.report(vec![i]);
        true
    }

    /// burp.Zg0y.ZN for one override family.
    fn run_family(&self, cx: &ScanCtx, kind: Override, base_status: u16) {
        use webprobe_variations::Accuracy;
        let (scheme, _) = origin_of(cx);
        let key = format!("{scheme}|{}:{}|{}", cx.host, cx.port, kind.label());
        // Zg0y.ZT: one attempt once the host is known to honour the
        // headers (Zggr.Z_Y / Z_l), else 3/5/7 by accuracy.
        let attempts = if known_overrides().lock().contains(&key) {
            1
        } else {
            match cx.settings.accuracy {
                Accuracy::MinimizeFalseNegatives => 3,
                Accuracy::Normal => 5,
                Accuracy::MinimizeFalsePositives => 7,
            }
        };
        let base = cx.req.as_bytes();
        let mut consistent = true;
        let mut last = None;
        let mut control = None;
        for _ in 0..attempts {
            if cx.stopped() {
                return;
            }
            let mut send = |raw: &[u8]| burp_send(cx, raw);
            let Some(probe) = send_override_probe(kind, base, base_status, &mut send) else {
                return;
            };
            if probe.reflected {
                known_overrides().lock().insert(key);
                self.report_override(cx, &probe, base_status, None);
                self.try_poison(cx, &probe, base_status);
                return;
            }
            // Zfkb.Ze / Zfki.Ze: the status changed (Zfki: not when
            // minimising false positives); Zg0y then checks that the
            // headers pointing at the real target keep the base status.
            let changed = status_body(&probe.resp).0 != base_status
                && !(kind == Override::Host
                    && cx.settings.accuracy == Accuracy::MinimizeFalsePositives);
            if !changed {
                consistent = false;
                break;
            }
            let ctl_req = busted(base, &cache_buster(), &kind.control(cx));
            let Some(ctl) = send(&ctl_req) else { return };
            if status_body(&ctl).0 != base_status {
                consistent = false;
                break;
            }
            control = Some((ctl_req, ctl));
            last = Some(probe);
        }
        if let (true, Some(probe), Some((crq, crs))) = (consistent, last, control) {
            known_overrides().lock().insert(key);
            self.try_poison(cx, &probe, base_status);
            self.report_override(cx, &probe, base_status, Some((&crq, &crs)));
        }
    }
}

impl RequestCheck for WebCachePoisoning {
    fn id(&self) -> &'static str {
        "active.web-cache-poisoning"
    }
    fn issue(&self) -> &'static str {
        "Web cache poisoning"
    }
    fn scope(&self) -> Scope {
        Scope::Request
    }
    fn run(&self, cx: &ScanCtx) {
        if cx.stopped()
            || cx.baseline.raw.is_empty()
            || !(cx.runs(self.issue()) || cx.runs(URL_OVERRIDE))
        {
            return;
        }
        // Zp22.Zt: skip a POST whose body is not form-encoded, multipart
        // or empty (the method constant is not decoded; POST assumed).
        if cx.entry.method.eq_ignore_ascii_case("POST") {
            let ct = util::get_header(&cx.parts.headers, "Content-Type")
                .unwrap_or_default()
                .to_ascii_lowercase();
            if !(ct.is_empty()
                || ct.contains("application/x-www-form-urlencoded")
                || ct.contains("multipart/"))
            {
                return;
            }
        }
        let base_status = status_body(&cx.baseline.raw).0;
        // Zp22.Zw: URL override (Zfkb) then Host override (Zfki).
        self.run_family(cx, Override::Url, base_status);
        self.run_family(cx, Override::Host, base_status);
    }
}

pub struct WebCacheDeception;

impl RequestCheck for WebCacheDeception {
    fn id(&self) -> &'static str {
        "active.web-cache-deception"
    }
    fn issue(&self) -> &'static str {
        "Web cache deception"
    }
    fn scope(&self) -> Scope {
        Scope::Request
    }
    fn run(&self, cx: &ScanCtx) {
        if cx.stopped()
            || cx.baseline.raw.is_empty()
            || !cx.runs(self.issue())
            || !matches!(
                cx.entry.method.to_ascii_uppercase().as_str(),
                "GET" | "HEAD"
            )
        {
            return;
        }
        let marker = rnd_letters(6).to_ascii_lowercase();
        let (path, query) = cx
            .entry
            .path
            .split_once('?')
            .map_or((cx.entry.path.as_str(), ""), |(p, q)| (p, q));
        let attacks: Vec<String> = ["/", "%2F", "%3F", "%23", "%00", "%20", "%0A", "%0D%0A"]
            .iter()
            .map(|delimiter| {
                format!(
                    "{path}{delimiter}{marker}.css{}",
                    if query.is_empty() {
                        String::new()
                    } else {
                        format!("?{query}")
                    }
                )
            })
            .collect();
        let mut send = |raw: &[u8]| burp_send(cx, raw);
        if let Some((hit, evidence)) = deception_probe(
            cx.req.as_bytes(),
            &cx.baseline.raw,
            &cx.entry.method,
            &attacks,
            || cx.stopped(),
            &mut send,
        ) {
            let base_cacheable = cacheable(&cx.baseline.raw);
            // An original page that is already public-cacheable gains less
            // from deception: rated low and tentative.
            let mut issue = mk(
                if base_cacheable { "low" } else { "medium" },
                self.issue(),
                &cx.entry,
                format!(
                    "A static-looking path variant <b>{}</b> returned the dynamic response with cacheability evidence, while the original response was {}.",
                    util::html_encode(&attacks[hit]),
                    if base_cacheable {
                        "also marked cacheable. A cache that stores responses by file extension will keep this page under the static-looking path whatever the application's own caching headers later say"
                    } else {
                        "not cacheable"
                    }
                ),
            );
            issue.confidence = if base_cacheable {
                "Tentative"
            } else {
                "Certain"
            }
            .into();
            cx.report(vec![issue.with_evidence(evidence)]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(body: &str, cache: bool) -> Vec<u8> {
        let control = if cache {
            "Cache-Control: public, max-age=60\r\n"
        } else {
            ""
        };
        format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n{control}Content-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
    }

    #[test]
    fn a_zero_lifetime_or_no_cache_is_not_cacheable() {
        let with =
            |cc: &str| format!("HTTP/1.1 200 OK\r\nCache-Control: {cc}\r\n\r\n").into_bytes();
        // Juice Shop's static index: stored but revalidated on every use.
        assert!(!cacheable(&with("public, max-age=0")));
        assert!(!cacheable(&with("no-cache")));
        assert!(!cacheable(&with("public, no-cache")));
        assert!(!cacheable(&with("max-age=600, s-maxage=0")));
        assert!(cacheable(&with("public, max-age=60")));
        assert!(cacheable(&with("max-age=0, s-maxage=300")));
        assert!(cacheable(&with("public")));
        assert!(!cacheable(&with("private, max-age=600")));
    }

    #[test]
    fn poisoning_requires_clean_retrieval_and_a_fresh_buster_control() {
        let base = b"GET /account HTTP/1.1\r\nHost: example.test\r\n\r\n";
        // A cache keyed on the URL only: whatever was primed under a buster
        // is served back for that buster.
        let mut cache: std::collections::HashMap<String, Vec<u8>> = Default::default();
        let mut send = |req: &[u8]| {
            let text = String::from_utf8_lossy(req).to_string();
            let line = text.lines().next().unwrap_or("").to_string();
            assert!(line.contains("=1"), "every request is cache-busted: {line}");
            if let Some(hit) = cache.get(&line) {
                return Some(hit.clone());
            }
            let body = text
                .lines()
                .find_map(|l| l.strip_prefix("X-Forwarded-Host: "))
                .map(|h| format!("<a href=//{h}/>"))
                .unwrap_or_else(|| "ordinary".into());
            let r = resp(&body, false);
            cache.insert(line, r.clone());
            Some(r)
        };
        let probe = send_override_probe(Override::Host, base, 200, &mut send).unwrap();
        assert!(probe.reflected);
        assert!(confirm_poisoning(&probe, base, 200, 0, &mut send).is_some());
        // Reflection without a cache: no poisoning.
        let mut uncached = |req: &[u8]| {
            let text = String::from_utf8_lossy(req).to_string();
            let body = text
                .lines()
                .find_map(|l| l.strip_prefix("X-Forwarded-Host: "))
                .map(|h| format!("<a href=//{h}/>"))
                .unwrap_or_else(|| "ordinary".into());
            Some(resp(&body, false))
        };
        let probe = send_override_probe(Override::Host, base, 200, &mut uncached).unwrap();
        assert!(probe.reflected);
        assert!(confirm_poisoning(&probe, base, 200, 2, &mut uncached).is_none());
    }

    #[test]
    fn deception_requires_cache_evidence_on_the_static_variant() {
        let base = b"GET /account HTTP/1.1\r\nHost: example.test\r\n\r\n";
        let base_resp = resp("private account", false);
        let mut cached = |req: &[u8]| {
            let cached = String::from_utf8_lossy(req).contains(".css");
            Some(resp("private account", cached))
        };
        let one = ["/account/abcdef.css".to_string()];
        assert!(deception_probe(base, &base_resp, "GET", &one, || false, &mut cached).is_some());
        let mut dynamic = |_req: &[u8]| Some(resp("private account", false));
        assert!(deception_probe(base, &base_resp, "GET", &one, || false, &mut dynamic).is_none());
        let already_cached = resp("private account", true);
        assert!(
            deception_probe(base, &already_cached, "GET", &one, || false, &mut dynamic).is_none()
        );
    }

    /// RV-17: the baseline is repeated twice for the whole probe, not twice
    /// per path; each path that keeps the baseline is sent three times.
    #[test]
    fn deception_repeats_the_baseline_once_for_all_paths() {
        let base = b"GET /account HTTP/1.1\r\nHost: example.test\r\n\r\n";
        let base_resp = resp("private account", false);
        let attacks: Vec<String> = (0..8).map(|i| format!("/account/{i}x.css")).collect();
        let (mut base_sends, mut attack_sends) = (0, 0);
        let mut dynamic = |req: &[u8]| {
            if req == base {
                base_sends += 1;
            } else {
                attack_sends += 1;
            }
            Some(resp("private account", false))
        };
        assert!(
            deception_probe(base, &base_resp, "GET", &attacks, || false, &mut dynamic).is_none()
        );
        assert_eq!((base_sends, attack_sends), (2, 8 * 3));
        // The fourth path hits: the probe stops there.
        let (mut base_sends, mut sent) = (0, Vec::new());
        let mut fourth = |req: &[u8]| {
            let text = String::from_utf8_lossy(req).to_string();
            if req == base {
                base_sends += 1;
            } else {
                sent.push(text.clone());
            }
            Some(resp("private account", text.contains("/3x.css")))
        };
        let (hit, _) =
            deception_probe(base, &base_resp, "GET", &attacks, || false, &mut fourth).unwrap();
        assert_eq!(hit, 3);
        assert_eq!(base_sends, 2);
        assert_eq!(sent.len(), 4 * 3);
    }
}

/// An input the cache may leave out of its key: a query parameter or a
/// cookie, with its current value.
#[derive(Clone, Debug, PartialEq)]
enum Input {
    Query(String, String),
    Cookie(String, String),
}

impl Input {
    fn name(&self) -> &str {
        match self {
            Input::Query(n, _) | Input::Cookie(n, _) => n,
        }
    }
    fn value(&self) -> &str {
        match self {
            Input::Query(_, v) | Input::Cookie(_, v) => v,
        }
    }
    fn kind(&self) -> &'static str {
        match self {
            Input::Query(..) => "query parameter",
            Input::Cookie(..) => "cookie",
        }
    }
}

/// The request's query parameters and cookies, in order.
fn cache_inputs(req: &str) -> Vec<Input> {
    let mut out = Vec::new();
    let target = req.split(' ').nth(1).unwrap_or("");
    if let Some((_, q)) = target.split_once('?') {
        for pair in q.split('&') {
            if let Some((n, v)) = pair.split_once('=')
                && !n.is_empty()
            {
                out.push(Input::Query(n.to_string(), util::url_decode(v)));
            }
        }
    }
    for line in req.split("\r\n").skip(1).take_while(|l| !l.is_empty()) {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        if !k.trim().eq_ignore_ascii_case("cookie") {
            continue;
        }
        for c in v.split(';') {
            if let Some((n, v)) = c.trim().split_once('=')
                && !n.is_empty()
            {
                out.push(Input::Cookie(n.to_string(), v.to_string()));
            }
        }
    }
    out
}

/// `req` with `input` set to `value` (letters only, so no encoding).
fn with_input(req: &str, input: &Input, value: &str) -> String {
    let (head, body) = req.split_once("\r\n\r\n").unwrap_or((req, ""));
    let mut lines: Vec<String> = head.split("\r\n").map(str::to_string).collect();
    match input {
        Input::Query(name, _) => {
            let mut it = lines[0].splitn(3, ' ');
            let (m, t, v) = (
                it.next().unwrap_or(""),
                it.next().unwrap_or(""),
                it.next().unwrap_or(""),
            );
            let (path, q) = t.split_once('?').unwrap_or((t, ""));
            let q = q
                .split('&')
                .map(|p| match p.split_once('=') {
                    Some((n, _)) if n == name => format!("{n}={value}"),
                    _ => p.to_string(),
                })
                .collect::<Vec<_>>()
                .join("&");
            lines[0] = format!("{m} {path}?{q} {v}");
        }
        Input::Cookie(name, _) => {
            for l in lines.iter_mut().skip(1) {
                let Some((k, v)) = l.split_once(':') else {
                    continue;
                };
                if !k.trim().eq_ignore_ascii_case("cookie") {
                    continue;
                }
                let v = v
                    .split(';')
                    .map(|c| match c.trim().split_once('=') {
                        Some((n, _)) if n == name => format!("{n}={value}"),
                        _ => c.trim().to_string(),
                    })
                    .collect::<Vec<_>>()
                    .join("; ");
                *l = format!("{k}: {v}");
            }
        }
    }
    format!("{}\r\n\r\n{body}", lines.join("\r\n"))
}

/// The response says it came from a cache: a hit status or a positive Age.
fn served_from_cache(resp: &[u8]) -> bool {
    let parts = util::parse_http(resp);
    let hit = [
        "X-Cache",
        "CF-Cache-Status",
        "CDN-Cache-Status",
        "X-CDN-Cache-Status",
        "X-Cache-Status",
    ]
    .iter()
    .any(|name| {
        util::get_header(&parts.headers, name)
            .is_some_and(|v| v.trim().to_ascii_lowercase().starts_with("hit"))
    });
    hit || util::get_header(&parts.headers, "Age")
        .and_then(|v| v.trim().parse::<u64>().ok())
        .is_some_and(|age| age > 0)
}

/// What the probe of one input found.
#[derive(Debug, PartialEq)]
enum Unkeyed {
    /// A canary sent in the input was served back to a request carrying a
    /// different value: the cache stored a response built from it.
    Poisoned { canary: String },
    /// The cache already held a response built from the input's current
    /// value, and served it to requests carrying other values.
    Stale,
}

/// Requests and their responses, kept as evidence.
type Exchanges = Vec<(String, Vec<u8>)>;

/// Probes one input. `send` returns the response, `None` when stopped.
/// Needs `baseline` to reflect the input's value.
fn probe_unkeyed(
    req: &str,
    baseline: &[u8],
    input: &Input,
    rnd: &mut dyn FnMut() -> String,
    send: &mut dyn FnMut(&str) -> Option<Vec<u8>>,
) -> Option<(Unkeyed, Exchanges)> {
    let orig = input.value();
    if orig.len() < 3 || !contains(baseline, orig) {
        return None;
    }
    let c1 = rnd();
    let q1 = with_input(req, input, &c1);
    let r1 = send(&q1)?;
    if contains(&r1, &c1) {
        let mut ev = vec![(q1, r1)];
        for _ in 0..2 {
            let c = rnd();
            let q = with_input(req, input, &c);
            let r = send(&q)?;
            if !contains(&r, &c1) || contains(&r, &c) {
                return None;
            }
            ev.push((q, r));
        }
        return Some((Unkeyed::Poisoned { canary: c1 }, ev));
    }
    if !(served_from_cache(&r1) && contains(&r1, orig)) {
        return None;
    }
    let c2 = rnd();
    let q2 = with_input(req, input, &c2);
    let r2 = send(&q2)?;
    if contains(&r2, &c2) || !contains(&r2, orig) || !served_from_cache(&r2) {
        return None;
    }
    Some((Unkeyed::Stale, vec![(q1, r1), (q2, r2)]))
}

/// Web cache poisoning through an unkeyed input (Burp's unkeyed parameter
/// and cookie probes): a query parameter or cookie the response reflects,
/// which the cache leaves out of its key. Runs only on cacheable responses
/// that reflect the input's value; at most eight inputs per request.
///
/// Unlike the override-header probes this cannot use a cache buster: the
/// input under test is the thing the cache ignores, so the probe's canary
/// may be served to other visitors until the entry expires. The canary is
/// ten random letters.
pub struct UnkeyedInputPoisoning;

impl RequestCheck for UnkeyedInputPoisoning {
    fn id(&self) -> &'static str {
        "active.web-cache-poisoning-unkeyed"
    }
    fn issue(&self) -> &'static str {
        "Web cache poisoning"
    }
    fn scope(&self) -> Scope {
        Scope::Request
    }
    fn run(&self, cx: &ScanCtx) {
        if cx.stopped()
            || !cx.runs(self.issue())
            || !cx.entry.method.eq_ignore_ascii_case("GET")
            || !cacheable(&cx.baseline.raw)
        {
            return;
        }
        let (_, body) = status_body(&cx.baseline.raw);
        for input in cache_inputs(&cx.req).iter().take(8) {
            if cx.stopped() {
                return;
            }
            let mut rnd = || rnd_letters(10).to_ascii_lowercase();
            let mut send = |raw: &str| burp_send(cx, raw.as_bytes());
            let Some((found, ev)) = probe_unkeyed(&cx.req, body, input, &mut rnd, &mut send) else {
                continue;
            };
            let name = util::html_encode(input.name());
            let kind = input.kind();
            let (how, confidence) = match &found {
                Unkeyed::Poisoned { canary } => (
                    format!(
                        "WebProbe sent the value {canary} in the {kind}, and the response reflected it. Requests that then carried different values in the {kind} received the same response containing {canary}, so the cache had stored it and served it to them."
                    ),
                    "Certain",
                ),
                Unkeyed::Stale => (
                    format!(
                        "The cache already held a response built from the {kind}'s current value, {}. Requests that carried different values in the {kind} were served that response from the cache.",
                        util::html_encode(input.value())
                    ),
                    "Firm",
                ),
            };
            let detail = format!(
                "The application reflects the value of the {kind} <b>{name}</b> in its response, and uses a cache that does not include this {kind} in its cache key.<br><br>{how}<br><br>An attacker who sends a request with a malicious value in the {kind} can have the resulting response stored and served to other users of the same URL."
            );
            let evidence = ev
                .iter()
                .map(|(q, r)| ScanEvidence::new(q.as_bytes(), Some(r)))
                .collect();
            let mut i = mk("high", self.issue(), &cx.entry, detail).with_evidence(evidence);
            i.confidence = confidence.into();
            cx.report(vec![i]);
            return;
        }
    }
}

#[cfg(test)]
mod unkeyed_tests {
    use super::*;
    use std::collections::HashMap;

    /// A cache keyed on the path only, or on the full request line and the
    /// Cookie header; the origin reflects `msg` and the `name` cookie.
    fn server(key_all: bool) -> impl FnMut(&str) -> Option<Vec<u8>> {
        let mut store: HashMap<String, Vec<u8>> = HashMap::new();
        move |req: &str| {
            let target = req.split(' ').nth(1).unwrap_or("/");
            let cookie = req
                .split("\r\n")
                .find_map(|l| l.strip_prefix("Cookie: "))
                .unwrap_or("");
            let key = if key_all {
                format!("{target}|{cookie}")
            } else {
                target.split('?').next().unwrap_or("/").to_string()
            };
            if let Some(hit) = store.get(&key) {
                let mut r = hit.clone();
                let s = String::from_utf8(r.clone()).unwrap().replacen(
                    "X-Cache: MISS",
                    "X-Cache: HIT",
                    1,
                );
                r = s.into_bytes();
                return Some(r);
            }
            let msg = target
                .split("msg=")
                .nth(1)
                .unwrap_or("")
                .split('&')
                .next()
                .unwrap_or("");
            let name = cookie
                .split("name=")
                .nth(1)
                .unwrap_or("")
                .split(';')
                .next()
                .unwrap_or("");
            let body = format!("<p>{msg} {name}</p>");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nCache-Control: public, max-age=60\r\nX-Cache: MISS\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .into_bytes();
            store.insert(key, resp.clone());
            Some(resp)
        }
    }

    fn letters() -> impl FnMut() -> String {
        let mut n = 0u8;
        move || {
            n += 1;
            format!("canary{}x", (b'a' + n) as char)
        }
    }

    const REQ: &str =
        "GET /n?msg=hello HTTP/1.1\r\nHost: t\r\nCookie: theme=light; name=alice\r\n\r\n";

    fn run(key_all: bool, warm: bool) -> Vec<Option<Unkeyed>> {
        let mut send = server(key_all);
        let base = send(REQ).unwrap();
        if !warm {
            // A fresh cache: drop what the baseline stored.
            send = server(key_all);
        }
        let (_, body) = status_body(&base);
        let body = body.to_vec();
        cache_inputs(REQ)
            .iter()
            .map(|i| probe_unkeyed(REQ, &body, i, &mut letters(), &mut send).map(|(u, _)| u))
            .collect()
    }

    #[test]
    fn inputs_are_read_from_the_query_and_the_cookies() {
        assert_eq!(
            cache_inputs(REQ),
            vec![
                Input::Query("msg".into(), "hello".into()),
                Input::Cookie("theme".into(), "light".into()),
                Input::Cookie("name".into(), "alice".into()),
            ]
        );
        let q = with_input(REQ, &Input::Cookie("name".into(), String::new()), "zz");
        assert!(q.contains("Cookie: theme=light; name=zz\r\n"), "{q}");
        let q = with_input(REQ, &Input::Query("msg".into(), String::new()), "zz");
        assert!(q.starts_with("GET /n?msg=zz HTTP/1.1\r\n"), "{q}");
    }

    #[test]
    fn a_path_keyed_cache_is_poisoned_through_the_query() {
        let got = run(false, false);
        assert!(matches!(got[0], Some(Unkeyed::Poisoned { .. })), "{got:?}");
    }

    #[test]
    fn a_warm_path_keyed_cache_serves_the_stale_value() {
        let got = run(false, true);
        assert_eq!(got[0], Some(Unkeyed::Stale));
        assert_eq!(got[2], Some(Unkeyed::Stale));
    }

    #[test]
    fn a_cache_keyed_on_everything_is_safe() {
        assert!(run(true, true).iter().all(Option::is_none));
        assert!(run(true, false).iter().all(Option::is_none));
    }

    #[test]
    fn an_input_the_page_does_not_reflect_is_skipped() {
        // `theme=light` is not in the page.
        assert_eq!(run(false, true)[1], None);
    }
}
