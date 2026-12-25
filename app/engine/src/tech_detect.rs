//! Technology fingerprinting, in the manner of Wappalyzer and whatweb:
//! servers, languages, frameworks, CMSs, JavaScript libraries, CDNs and
//! security products, told from response headers, cookies, the generator
//! meta tag, script URLs and page text, with versions where they show.
//! WebProbe's own rule set.
//!
//! Works over captured traffic (no requests) in the desktop's "Identify
//! technologies" site-map action and the `identify_technologies` agent
//! tool, and over fetched pages in `webprobe-headless tech`.

use std::collections::BTreeMap;

/// Where a rule looks.
#[derive(Clone, Copy, Debug)]
enum On {
    /// A header by name; the pattern runs on its value.
    Header(&'static str),
    /// A cookie name (the pattern runs on the name).
    Cookie,
    /// `<meta name="generator" content=...>`.
    Generator,
    /// `src` of a `<script>`.
    Script,
    /// The body text.
    Body,
}

struct Rule {
    name: &'static str,
    category: &'static str,
    on: On,
    /// A regular expression (case-insensitive); a first capture group, if
    /// any, is the version.
    pattern: &'static str,
}

const fn r(name: &'static str, category: &'static str, on: On, pattern: &'static str) -> Rule {
    Rule {
        name,
        category,
        on,
        pattern,
    }
}

use On::*;

#[rustfmt::skip]
const RULES: &[Rule] = &[
    // Web servers and proxies
    r("Nginx", "Web server", Header("server"), r"nginx(?:/([\d.]+))?"),
    r("Apache HTTP Server", "Web server", Header("server"), r"apache(?:/([\d.]+))?"),
    r("Microsoft IIS", "Web server", Header("server"), r"microsoft-iis(?:/([\d.]+))?"),
    r("LiteSpeed", "Web server", Header("server"), r"litespeed"),
    r("Caddy", "Web server", Header("server"), r"caddy"),
    r("OpenResty", "Web server", Header("server"), r"openresty(?:/([\d.]+))?"),
    r("Envoy", "Proxy", Header("server"), r"envoy"),
    r("Envoy", "Proxy", Header("x-envoy-upstream-service-time"), r"."),
    r("Gunicorn", "Web server", Header("server"), r"gunicorn(?:/([\d.]+))?"),
    r("uvicorn", "Web server", Header("server"), r"uvicorn"),
    r("Kestrel", "Web server", Header("server"), r"kestrel"),
    r("Jetty", "Web server", Header("server"), r"jetty(?:\(([\d.]+)|/([\d.]+))?"),
    r("Apache Tomcat", "Web server", Header("server"), r"tomcat|coyote"),
    r("Apache Tomcat", "Web server", Body, r"apache tomcat/([\d.]+)"),
    r("Werkzeug", "Web server", Header("server"), r"werkzeug(?:/([\d.]+))?"),
    r("Varnish", "Cache", Header("via"), r"varnish"),
    r("Varnish", "Cache", Header("x-varnish"), r"."),
    r("Squid", "Cache", Header("via"), r"squid(?:/([\d.]+))?"),
    r("Traefik", "Proxy", Header("server"), r"traefik"),
    r("HAProxy", "Proxy", Header("server"), r"haproxy"),
    // CDNs and security
    r("Cloudflare", "CDN", Header("server"), r"cloudflare"),
    r("Cloudflare", "CDN", Header("cf-ray"), r"."),
    r("Amazon CloudFront", "CDN", Header("x-amz-cf-id"), r"."),
    r("Amazon CloudFront", "CDN", Header("via"), r"cloudfront"),
    r("Fastly", "CDN", Header("x-served-by"), r"cache-"),
    r("Akamai", "CDN", Header("x-akamai-transformed"), r"."),
    r("Akamai", "CDN", Header("server"), r"akamaighost"),
    r("Azure Front Door", "CDN", Header("x-azure-ref"), r"."),
    r("Vercel", "PaaS", Header("x-vercel-id"), r"."),
    r("Netlify", "PaaS", Header("x-nf-request-id"), r"."),
    r("Heroku", "PaaS", Header("via"), r"vegur"),
    r("Amazon S3", "Storage", Header("server"), r"amazons3"),
    r("Google Cloud Storage", "Storage", Header("x-goog-generation"), r"."),
    r("Imperva", "WAF", Header("x-iinfo"), r"."),
    r("Imperva", "WAF", Cookie, r"^incap_ses_|^visid_incap_"),
    r("Sucuri", "WAF", Header("x-sucuri-id"), r"."),
    r("AWS WAF", "WAF", Cookie, r"^aws-waf-token$"),
    r("F5 BIG-IP", "Load balancer", Cookie, r"^BIGipServer"),
    r("AWS Elastic Load Balancing", "Load balancer", Cookie, r"^AWSALB"),
    // Languages and runtimes
    r("PHP", "Language", Header("x-powered-by"), r"php(?:/([\d.]+))?"),
    r("PHP", "Language", Cookie, r"^PHPSESSID$"),
    r("ASP.NET", "Framework", Header("x-powered-by"), r"asp\.net"),
    r("ASP.NET", "Framework", Header("x-aspnet-version"), r"([\d.]+)"),
    r("ASP.NET", "Framework", Cookie, r"^ASP\.NET_SessionId$|^\.AspNetCore\."),
    r("ASP.NET MVC", "Framework", Header("x-aspnetmvc-version"), r"([\d.]+)"),
    r("Java", "Language", Cookie, r"^JSESSIONID$"),
    r("Express", "Framework", Header("x-powered-by"), r"express"),
    r("Node.js", "Language", Header("x-powered-by"), r"express|next\.js|nuxt"),
    r("Next.js", "Framework", Header("x-powered-by"), r"next\.js(?: ([\d.]+))?"),
    r("Next.js", "Framework", Body, r#"<script id="__NEXT_DATA__"|/_next/static/"#),
    r("Nuxt", "Framework", Body, r"window\.__NUXT__|/_nuxt/"),
    r("Django", "Framework", Cookie, r"^csrftoken$|^django_language$"),
    r("Django", "Framework", Body, r#"name=['"]csrfmiddlewaretoken['"]"#),
    r("Flask", "Framework", Header("server"), r"werkzeug"),
    r("Ruby on Rails", "Framework", Cookie, r"^_[a-z0-9_]+_session$"),
    r("Ruby on Rails", "Framework", Body, r#"<meta name="csrf-param" content="authenticity_token""#),
    r("Laravel", "Framework", Cookie, r"^laravel_session$|^XSRF-TOKEN$"),
    r("Symfony", "Framework", Header("x-debug-token"), r"."),
    r("Spring", "Framework", Body, r"whitelabel error page"),
    r("Spring", "Framework", Header("x-application-context"), r"."),
    r("Struts", "Framework", Body, r"\.action[\x22'?]"),
    r("ColdFusion", "Language", Cookie, r"^CFID$|^CFTOKEN$"),
    r("Phusion Passenger", "Web server", Header("x-powered-by"), r"phusion passenger(?:\(r\))?(?: ([\d.]+))?"),
    // CMSs and platforms
    r("WordPress", "CMS", Generator, r"wordpress ?([\d.]+)?"),
    r("WordPress", "CMS", Body, r"/wp-content/|/wp-includes/"),
    r("WordPress", "CMS", Header("link"), r"/wp-json/"),
    r("Drupal", "CMS", Generator, r"drupal ?(\d+)?"),
    r("Drupal", "CMS", Header("x-drupal-cache"), r"."),
    r("Drupal", "CMS", Header("x-generator"), r"drupal ?(\d+)?"),
    r("Joomla", "CMS", Generator, r"joomla!? ?([\d.]+)?"),
    r("Magento", "E-commerce", Body, r"mage/cookies|Magento_"),
    r("Shopify", "E-commerce", Header("x-shopid"), r"."),
    r("Shopify", "E-commerce", Body, r"cdn\.shopify\.com"),
    r("WooCommerce", "E-commerce", Body, r"woocommerce"),
    r("Ghost", "CMS", Generator, r"ghost ?([\d.]+)?"),
    r("Hugo", "Static site generator", Generator, r"hugo ?([\d.]+)?"),
    r("Jekyll", "Static site generator", Generator, r"jekyll v?([\d.]+)?"),
    r("Gatsby", "Static site generator", Generator, r"gatsby ?([\d.]+)?"),
    r("Wix", "CMS", Header("x-wix-request-id"), r"."),
    r("Squarespace", "CMS", Body, r"static\.squarespace\.com"),
    r("Confluence", "Wiki", Header("x-confluence-request-time"), r"."),
    r("Jira", "Issue tracker", Header("x-arequestid"), r"."),
    r("Jenkins", "CI", Header("x-jenkins"), r"([\d.]+)"),
    r("GitLab", "Code hosting", Cookie, r"^_gitlab_session$"),
    r("Grafana", "Monitoring", Body, r"grafana-app|window\.grafanaBootData"),
    r("Kibana", "Monitoring", Header("kbn-name"), r"."),
    r("phpMyAdmin", "Database admin", Body, r"phpmyadmin"),
    r("Keycloak", "Identity", Body, r"/auth/resources/[^/]+/login/keycloak|kc-form-login"),
    // JavaScript libraries and front-end frameworks
    r("jQuery", "JavaScript library", Script, r"jquery[.-]?([\d.]+)?(?:\.min)?\.js"),
    r("jQuery UI", "JavaScript library", Script, r"jquery-ui[.-]?([\d.]+)?"),
    r("Bootstrap", "UI framework", Script, r"bootstrap[.-]?([\d.]+)?(?:\.bundle)?(?:\.min)?\.js"),
    r("Bootstrap", "UI framework", Body, r"bootstrap(?:\.min)?\.css"),
    r("React", "JavaScript framework", Body, r"data-reactroot|__REACT_DEVTOOLS|react-dom"),
    r("React", "JavaScript framework", Script, r"react(?:\.production)?(?:\.min)?\.js|react-dom"),
    r("Vue.js", "JavaScript framework", Body, r"data-v-[0-9a-f]{8}|__VUE__"),
    r("Vue.js", "JavaScript framework", Script, r"vue(?:@([\d.]+))?(?:/dist/vue)?(?:\.global)?(?:\.min)?\.js"),
    r("Angular", "JavaScript framework", Body, r#"ng-version="([\d.]+)""#),
    r("AngularJS", "JavaScript framework", Body, r"ng-app=|ng-controller="),
    r("AngularJS", "JavaScript framework", Script, r"angular(?:js)?[./-]?([\d.]+)?(?:/angular)?(?:\.min)?\.js"),
    r("Svelte", "JavaScript framework", Body, r"svelte-[a-z0-9]{6}"),
    r("Lodash", "JavaScript library", Script, r"lodash(?:\.min)?\.js|lodash@([\d.]+)"),
    r("Moment.js", "JavaScript library", Script, r"moment(?:\.min)?\.js|moment@([\d.]+)"),
    r("Font Awesome", "Font", Body, r"font-?awesome"),
    r("Google Analytics", "Analytics", Body, r"google-analytics\.com/|googletagmanager\.com/gtag"),
    r("Google Tag Manager", "Tag manager", Body, r"googletagmanager\.com/gtm\.js"),
    r("reCAPTCHA", "Security", Script, r"google\.com/recaptcha"),
    r("hCaptcha", "Security", Script, r"hcaptcha\.com"),
    r("Stripe", "Payments", Script, r"js\.stripe\.com"),
    r("Swagger UI", "API documentation", Body, r"swagger-ui"),
    r("GraphQL", "API", Body, r"graphiql|graphql-playground"),
];

/// A technology found, with the evidence and any version seen.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Tech {
    pub name: String,
    pub category: String,
    /// The highest version seen, if any.
    pub version: Option<String>,
    /// What showed it, e.g. "Server: nginx/1.25.3".
    pub evidence: String,
    /// URLs it was seen on (first few).
    pub urls: Vec<String>,
}

fn compiled() -> &'static [(usize, regex::Regex)] {
    static RE: std::sync::LazyLock<Vec<(usize, regex::Regex)>> = std::sync::LazyLock::new(|| {
        RULES
            .iter()
            .enumerate()
            .filter_map(|(i, r)| {
                regex::RegexBuilder::new(r.pattern)
                    .case_insensitive(true)
                    .size_limit(1 << 20)
                    .build()
                    .ok()
                    .map(|re| (i, re))
            })
            .collect()
    });
    &RE
}

/// The version a rule found. The rules take the numbers; what stands behind
/// them stays with them when it says that this is not yet that version
/// (`9.0.0.M1`, `8.3.0RC1`).
fn first_capture(c: &regex::Captures<'_>, text: &str) -> Option<String> {
    static PRE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(
            r"(?i)^[-.]?(?:rc|alpha|beta|preview|canary|dev|snapshot|m\d|a\d|b\d)[-.]?\d*",
        )
        .expect("pre-release")
    });
    c.iter().skip(1).flatten().find_map(|m| {
        let version = m.as_str().trim_matches('.');
        let end = m.start() + m.as_str().trim_end_matches('.').len();
        let pre = PRE.find(&text[end..]).map_or("", |p| p.as_str());
        (!version.is_empty()).then(|| format!("{version}{pre}"))
    })
}

/// Larger dotted version first ("1.10" > "1.9").
fn newer(a: &str, b: &str) -> bool {
    let parse = |s: &str| -> Vec<u64> { s.split('.').map(|x| x.parse().unwrap_or(0)).collect() };
    parse(a) > parse(b)
}

const MAX_BODY: usize = 512 * 1024;

/// What `resp` (a raw response) shows, tagged with `url`.
pub fn detect(resp: &[u8], url: &str, into: &mut BTreeMap<String, Tech>) {
    hits(resp, |_| true, &mut |rule, evidence, version| {
        let t = into.entry(rule.name.to_string()).or_insert_with(|| Tech {
            name: rule.name.to_string(),
            category: rule.category.to_string(),
            version: None,
            evidence: evidence.chars().take(160).collect(),
            urls: Vec::new(),
        });
        if let Some(v) = version
            && t.version.as_deref().is_none_or(|old| newer(&v, old))
        {
            t.version = Some(v);
            t.evidence = evidence.chars().take(160).collect();
        }
        if t.urls.len() < 5 && !t.urls.iter().any(|u| u == url) {
            t.urls.push(url.to_string());
        }
    });
}

/// A product and version that one response names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shown {
    pub name: &'static str,
    pub version: String,
    /// What showed it, e.g. "server: nginx/1.25.3".
    pub evidence: String,
}

/// The versions `resp` names of the technologies that are `wanted`. Only the
/// rules that can give one run: it is asked for every response.
pub fn versions(resp: &[u8], wanted: impl Fn(&str) -> bool) -> Vec<Shown> {
    let mut out: Vec<Shown> = Vec::new();
    let gives_one = |rule: &Rule| rule.pattern.contains(r"\d") && wanted(rule.name);
    hits(resp, gives_one, &mut |rule, evidence, version| {
        let Some(version) = version else { return };
        if !out
            .iter()
            .any(|s| s.name == rule.name && s.version == version)
        {
            out.push(Shown {
                name: rule.name,
                version,
                evidence: evidence.chars().take(160).collect(),
            });
        }
    });
    out
}

/// Tell `found` of each rule of the `wanted` that `resp` matches: what showed
/// it, and the version.
fn hits(
    resp: &[u8],
    wanted: impl Fn(&Rule) -> bool,
    found: &mut dyn FnMut(&'static Rule, String, Option<String>),
) {
    let head_end = webprobe_support::util::find_head_end(resp).unwrap_or(resp.len());
    let head = String::from_utf8_lossy(&resp[..head_end]);
    let body_bytes = &resp[head_end..resp.len().min(head_end + MAX_BODY)];
    let body = String::from_utf8_lossy(body_bytes);
    let headers: Vec<(String, String)> = head
        .lines()
        .skip(1)
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            Some((k.trim().to_ascii_lowercase(), v.trim().to_string()))
        })
        .collect();
    let cookies: Vec<String> = headers
        .iter()
        .filter(|(k, _)| k == "set-cookie")
        .filter_map(|(_, v)| v.split('=').next().map(|n| n.trim().to_string()))
        .collect();
    let html = body.to_ascii_lowercase().contains('<');
    let generator: Vec<String> = if html {
        meta_generators(&body)
    } else {
        Vec::new()
    };
    let scripts: Vec<String> = if html { script_srcs(&body) } else { Vec::new() };
    for (i, re) in compiled() {
        let rule = &RULES[*i];
        if !wanted(rule) {
            continue;
        }
        let hit: Option<(String, Option<String>)> = match rule.on {
            Header(name) => headers
                .iter()
                .filter(|(k, _)| k == name)
                .find_map(|(k, v)| {
                    re.captures(v)
                        .map(|c| (format!("{k}: {v}"), first_capture(&c, v)))
                }),
            Cookie => cookies
                .iter()
                .find(|c| re.is_match(c))
                .map(|c| (format!("cookie {c}"), None)),
            Generator => generator.iter().find_map(|g| {
                re.captures(g)
                    .map(|c| (format!("generator {g}"), first_capture(&c, g)))
            }),
            Script => scripts.iter().find_map(|s| {
                re.captures(s)
                    .map(|c| (format!("script {s}"), first_capture(&c, s)))
            }),
            Body => {
                if html || !body.is_empty() {
                    re.captures(&body).map(|c| {
                        let m = c.get(0).map(|m| m.as_str()).unwrap_or("");
                        (
                            format!("body {}", m.chars().take(80).collect::<String>()),
                            first_capture(&c, &body),
                        )
                    })
                } else {
                    None
                }
            }
        };
        let Some((evidence, version)) = hit else {
            continue;
        };
        found(rule, evidence, version);
    }
}

fn attr<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let low = tag.to_ascii_lowercase();
    let i = low.find(&format!("{name}="))? + name.len() + 1;
    let rest = &tag[i..];
    let q = rest.chars().next()?;
    if q == '"' || q == '\'' {
        rest[1..].split(q).next()
    } else {
        rest.split([' ', '>']).next()
    }
}

fn tags<'a>(body: &'a str, open: &str) -> Vec<&'a str> {
    let low = body.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(i) = low[from..].find(open) {
        let s = from + i;
        let e = low[s..].find('>').map(|j| s + j).unwrap_or(low.len());
        out.push(&body[s..e]);
        from = e;
    }
    out
}

fn meta_generators(body: &str) -> Vec<String> {
    tags(body, "<meta")
        .into_iter()
        .filter(|t| attr(t, "name").is_some_and(|n| n.eq_ignore_ascii_case("generator")))
        .filter_map(|t| attr(t, "content").map(str::to_string))
        .collect()
}

fn script_srcs(body: &str) -> Vec<String> {
    tags(body, "<script")
        .into_iter()
        .filter_map(|t| attr(t, "src").map(str::to_string))
        .collect()
}

/// Technologies over many responses, by category then name.
pub fn detect_all<'a>(responses: impl IntoIterator<Item = (&'a [u8], String)>) -> Vec<Tech> {
    let mut map = BTreeMap::new();
    for (resp, url) in responses {
        detect(resp, &url, &mut map);
    }
    let mut v: Vec<Tech> = map.into_values().collect();
    v.sort_by(|a, b| (&a.category, &a.name).cmp(&(&b.category, &b.name)));
    v
}

/// The captured responses from `origin` with their URLs, read where they
/// are kept, until `stop`.
fn captured<'a>(
    entries: &'a [impl std::borrow::Borrow<crate::net::HistEntry>],
    origin: &'a str,
    stop: &'a std::sync::atomic::AtomicBool,
) -> impl Iterator<Item = (&'a [u8], String)> {
    entries
        .iter()
        .map(|e| e.borrow())
        .take_while(|_| !stop.load(std::sync::atomic::Ordering::Relaxed))
        .filter(move |e| crate::net::history_host_is(e, origin))
        .filter_map(move |e| Some((e.resp_raw.as_deref()?, format!("{origin}{}", e.path))))
}

/// The technologies seen in captured responses from `origin`
/// (`scheme://host[:port]`), without sending anything.
pub fn from_history(
    entries: &[impl std::borrow::Borrow<crate::net::HistEntry>],
    origin: &str,
    stop: &std::sync::atomic::AtomicBool,
) -> Vec<Tech> {
    detect_all(captured(entries, origin, stop))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(headers: &str, body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 200 OK\r\n{headers}Content-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    #[test]
    fn rules_compile() {
        assert_eq!(compiled().len(), RULES.len());
    }

    #[test]
    fn headers_cookies_generator_and_scripts() {
        let r = resp(
            "Server: nginx/1.25.3\r\nX-Powered-By: PHP/8.2.12\r\nSet-Cookie: PHPSESSID=abc; path=/\r\nCF-RAY: 8a1-LHR\r\n",
            "<html><head><meta name=\"generator\" content=\"WordPress 6.4.2\">\
             <script src=\"/wp-includes/js/jquery/jquery-3.7.1.min.js\"></script>\
             <script src='https://cdn.example/bootstrap-5.3.2.bundle.min.js'></script></head>\
             <body><div data-v-1a2b3c4d>x</div></body></html>",
        );
        let got = detect_all([(r.as_slice(), "https://h/".to_string())]);
        let v = |n: &str| {
            got.iter()
                .find(|t| t.name == n)
                .and_then(|t| t.version.clone())
        };
        let has = |n: &str| got.iter().any(|t| t.name == n);
        assert_eq!(v("Nginx").as_deref(), Some("1.25.3"));
        assert_eq!(v("PHP").as_deref(), Some("8.2.12"));
        assert_eq!(v("WordPress").as_deref(), Some("6.4.2"));
        assert_eq!(v("jQuery").as_deref(), Some("3.7.1"));
        assert_eq!(v("Bootstrap").as_deref(), Some("5.3.2"));
        assert!(has("Cloudflare") && has("Vue.js"));
        assert!(!has("Microsoft IIS") && !has("Django"));
    }

    /// #1862: the responses of a big site are not copied to look at them,
    /// and Stop is seen between two of them.
    #[test]
    fn captured_responses_are_read_in_place() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let entry = |host: &str, path: &str| crate::net::HistEntry {
            host: host.into(),
            path: path.into(),
            resp_raw: Some(resp("Server: nginx\r\n", "").into()),
            ..Default::default()
        };
        let entries = [entry("h", "/a"), entry("other", "/"), entry("h", "/b")];
        let stop = AtomicBool::new(false);
        let mut seen = captured(&entries, "http://h", &stop);
        let (first, url) = seen.next().unwrap();
        assert_eq!(url, "http://h/a");
        let kept = entries[0].resp_raw.as_ref().unwrap();
        assert!(std::ptr::eq(first, &kept[..]), "copied");
        stop.store(true, Ordering::Relaxed);
        assert!(seen.next().is_none());
        stop.store(false, Ordering::Relaxed);
        assert_eq!(from_history(&entries, "http://h", &stop)[0].urls.len(), 2);
    }

    #[test]
    fn the_newest_version_wins_across_pages() {
        let a = resp("Server: Apache/2.4.9\r\n", "");
        let b = resp("Server: Apache/2.4.58 (Ubuntu)\r\n", "");
        let got = detect_all([(a.as_slice(), "u1".into()), (b.as_slice(), "u2".into())]);
        let t = got.iter().find(|t| t.name == "Apache HTTP Server").unwrap();
        assert_eq!(t.version.as_deref(), Some("2.4.58"));
        assert_eq!(t.urls, vec!["u1", "u2"]);
    }
}
