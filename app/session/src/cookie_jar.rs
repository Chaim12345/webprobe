// Session-handling cookie jar.
//
// Burp keeps one cookie jar for the whole suite: responses seen by the tools
// ticked under "Monitor the following tools' traffic to update the cookie
// jar" (Proxy by default) feed it, and the default session handling rule
// "Use cookies from Burp's cookie jar" (scope: Scanner by default) puts its
// cookies on outgoing requests. This module is that jar: storage follows the
// browser rules of RFC 6265 (domain, path, Secure, expiry) so a cookie only
// ever goes back to a host that could have set it.

/// One stored cookie.
#[derive(Clone, Debug, PartialEq)]
pub struct Cookie {
    /// Lower-case domain without a leading dot.
    pub domain: String,
    /// True when the cookie had no Domain attribute: it is sent to exactly
    /// this host and not to its subdomains.
    pub host_only: bool,
    pub path: String,
    pub name: String,
    pub value: String,
    pub secure: bool,
    /// Unix seconds; `None` for a session cookie.
    pub expires: Option<u64>,
}

/// How long ago a cookie must have expired to be taken out of a request, as in
/// Burp: the server's clock may differ from this one.
const LONG_EXPIRED: u64 = 24 * 60 * 60;

/// How many cookies that servers took back are remembered.
const MAX_EXPIRED: usize = 1000;

/// Which tools feed the jar and which have its cookies applied.
pub const TOOLS: [&str; 7] = [
    "Proxy",
    "Scanner",
    "Repeater",
    "Intruder",
    "Sequencer",
    "Target",
    "Extensions",
];

#[derive(Clone, Debug, PartialEq)]
pub struct CookieJar {
    pub cookies: Vec<Cookie>,
    /// Cookies a server took back: a request that still has one goes out
    /// without it (#2370). Not saved with the project.
    pub expired: Vec<Cookie>,
    /// Tools whose responses update the jar (Burp's default: Proxy only).
    pub update_from: Vec<String>,
    /// Tools whose requests get the jar's cookies (Burp's default session
    /// handling rule covers the Scanner).
    pub apply_to: Vec<String>,
}

impl Default for CookieJar {
    fn default() -> Self {
        CookieJar {
            cookies: Vec::new(),
            expired: Vec::new(),
            update_from: vec!["Proxy".into()],
            apply_to: vec!["Scanner".into()],
        }
    }
}

/// Host without port, lower case.
fn bare_host(host: &str) -> String {
    let h = host.trim();
    let h = if h.starts_with('[') {
        h.split(']').next().map(|s| &s[1..]).unwrap_or(h)
    } else {
        h.rsplit_once(':')
            .filter(|(_, p)| p.bytes().all(|b| b.is_ascii_digit()))
            .map(|(h, _)| h)
            .unwrap_or(h)
    };
    h.to_ascii_lowercase()
}

fn is_ip(host: &str) -> bool {
    host.parse::<std::net::IpAddr>().is_ok()
}

/// True when `domain` is itself a public suffix (`com`, `co.uk`,
/// `github.io`), by the Public Suffix List compiled into the `psl` crate.
pub fn is_public_suffix(domain: &str) -> bool {
    psl::suffix_str(domain).is_some_and(|suffix| suffix.eq_ignore_ascii_case(domain))
}

/// How many cookies one site may have, as in browsers. A site is a registrable
/// domain (`example.co.uk`) with everything under it.
pub const MAX_SITE_COOKIES: usize = 180;

/// The site `domain` belongs to; an address or a public suffix is its own.
fn site_of(domain: &str) -> &str {
    if is_ip(domain) {
        return domain;
    }
    psl::domain_str(domain).unwrap_or(domain)
}

/// RFC 6265 5.1.3: the host is the domain, or a subdomain of it.
pub fn domain_matches(host: &str, domain: &str) -> bool {
    host == domain
        || (!is_ip(host)
            && host.len() > domain.len()
            && host.ends_with(domain)
            && host.as_bytes()[host.len() - domain.len() - 1] == b'.')
}

/// RFC 6265 5.1.4: the request path is the cookie path or below it.
pub fn path_matches(request_path: &str, cookie_path: &str) -> bool {
    let p = path_alone(request_path);
    p == cookie_path
        || (p.starts_with(cookie_path)
            && (cookie_path.ends_with('/') || p.as_bytes().get(cookie_path.len()) == Some(&b'/')))
}

/// The path of a request target without its query. A request to a proxy has
/// the whole URL there.
fn path_alone(target: &str) -> &str {
    let p = target.split(['?', '#']).next().unwrap_or_default();
    let p = match p.split_once("://") {
        Some((_, rest)) if !p.starts_with('/') => rest.find('/').map_or("", |i| &rest[i..]),
        _ => p,
    };
    if p.is_empty() { "/" } else { p }
}

/// RFC 6265 5.1.4: the default cookie path of a request path.
pub fn default_path(request_path: &str) -> String {
    let p = path_alone(request_path);
    if !p.starts_with('/') {
        return "/".to_string();
    }
    match p.rfind('/') {
        Some(0) | None => "/".to_string(),
        Some(i) => p[..i].to_string(),
    }
}

/// Unix seconds of an HTTP date ("Wed, 21 Oct 2015 07:28:00 GMT", also the
/// older "21-Oct-15" forms); `None` when it cannot be read.
pub fn parse_http_date(text: &str) -> Option<u64> {
    let mut day = None;
    let mut month = None;
    let mut year = None;
    let mut time = None;
    for tok in text.split([' ', ',', '-']).filter(|t| !t.is_empty()) {
        if tok.contains(':') {
            // Clock fields in range only: no overflow from a hostile header.
            let mut it = tok.split(':').map(|n| n.parse::<u64>().ok());
            let (hh, mm, ss) = (it.next()??, it.next()??, it.next().flatten().unwrap_or(0));
            if hh > 23 || mm > 59 || ss > 60 {
                return None;
            }
            time = Some((hh, mm, ss));
        } else if let Ok(n) = tok.parse::<i64>() {
            if day.is_none() && (1..=31).contains(&n) && tok.len() <= 2 {
                day = Some(n);
            } else if year.is_none() {
                // Years outside 0..=9999 are not dates (and would overflow).
                if !(0..=9999).contains(&n) {
                    return None;
                }
                year = Some(match n {
                    0..=69 => n + 2000,
                    70..=99 => n + 1900,
                    _ => n,
                });
            }
        } else if month.is_none() && tok.len() >= 3 {
            // Compare bytes: slicing the &str at 3 panicked inside a multi-byte
            // character (found by the fuzz test).
            let m = [
                "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
            ]
            .iter()
            .position(|m| tok.as_bytes()[..3].eq_ignore_ascii_case(m.as_bytes()));
            month = m.map(|m| m as i64 + 1).or(month);
        }
    }
    let (d, m, y, (hh, mm, ss)) = (day?, month?, year?, time?);
    // Days from the civil date (Howard Hinnant's algorithm).
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = if y2 >= 0 { y2 } else { y2 - 399 } / 400;
    let yoe = y2 - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    if days < 0 {
        return Some(0);
    }
    Some(days as u64 * 86_400 + hh * 3600 + mm * 60 + ss)
}

impl CookieJar {
    /// Store one Set-Cookie header value received from `host` for a request
    /// to `request_path`. Returns false when the cookie is rejected (no name,
    /// or a Domain the host does not belong to). A cookie that is already
    /// expired deletes the stored one.
    pub fn set_cookie(
        &mut self,
        host: &str,
        request_path: &str,
        header_value: &str,
        now: u64,
    ) -> bool {
        let host = bare_host(host);
        let mut parts = header_value.split(';');
        let Some((name, value)) = parts.next().and_then(|nv| nv.split_once('=')) else {
            return false;
        };
        let (name, value) = (name.trim(), value.trim());
        if name.is_empty() {
            return false;
        }
        let mut c = Cookie {
            domain: host.clone(),
            host_only: true,
            path: default_path(request_path),
            name: name.to_string(),
            value: value.to_string(),
            secure: false,
            expires: None,
        };
        let mut max_age: Option<i64> = None;
        for attr in parts {
            let (k, v) = attr
                .split_once('=')
                .map(|(k, v)| (k.trim(), v.trim()))
                .unwrap_or((attr.trim(), ""));
            match k.to_ascii_lowercase().as_str() {
                "domain" if !v.is_empty() => {
                    let d = v.trim_start_matches('.').to_ascii_lowercase();
                    if !domain_matches(&host, &d) {
                        return false;
                    }
                    // RFC 6265 5.3 step 5: a cookie for a public suffix
                    // (`Domain=co.uk`) would be sent to every site under
                    // it. Browsers reject it unless the host is the suffix.
                    if d != host && is_public_suffix(&d) {
                        return false;
                    }
                    c.domain = d;
                    c.host_only = false;
                }
                "path" if v.starts_with('/') => c.path = v.to_string(),
                "secure" => c.secure = true,
                "max-age" => max_age = v.parse().ok(),
                "expires" => c.expires = parse_http_date(v).or(c.expires),
                _ => {}
            }
        }
        // Max-Age wins over Expires.
        if let Some(age) = max_age {
            c.expires = Some(if age <= 0 { 0 } else { now + age as u64 });
        }
        let other = |o: &Cookie| !(o.name == c.name && o.domain == c.domain && o.path == c.path);
        self.cookies.retain(other);
        self.expired.retain(other);
        if let Some(when) = c.expires.filter(|e| *e <= now) {
            if when + LONG_EXPIRED < now {
                if self.expired.len() >= MAX_EXPIRED {
                    self.expired.remove(0);
                }
                self.expired.push(c);
            }
            return true;
        }
        let site = site_of(&c.domain).to_string();
        self.cookies.push(c);
        self.bound_site(&site, now);
        true
    }

    /// Keep a site within [`MAX_SITE_COOKIES`]: a site that sets a new name on
    /// every response would fill the jar without end. Expired cookies go
    /// first, then the ones set longest ago.
    fn bound_site(&mut self, site: &str, now: u64) {
        let of_site = |c: &Cookie| domain_matches(&c.domain, site);
        let count = |jar: &Self| jar.cookies.iter().filter(|c| of_site(c)).count();
        if count(self) <= MAX_SITE_COOKIES {
            return;
        }
        self.purge_expired(now);
        let mut excess = count(self).saturating_sub(MAX_SITE_COOKIES);
        self.cookies.retain(|c| {
            let goes = excess > 0 && of_site(c);
            excess -= usize::from(goes);
            !goes
        });
    }

    /// Store every Set-Cookie of a response. Returns how many were accepted.
    pub fn update_from_response(
        &mut self,
        host: &str,
        request_path: &str,
        response: &[u8],
        now: u64,
    ) -> usize {
        let parts = webprobe_support::util::parse_http(response);
        parts
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("Set-Cookie"))
            .filter(|(_, v)| self.set_cookie(host, request_path, v, now))
            .count()
    }

    /// The cookies to send to this URL, longest path first (RFC 6265 5.4).
    pub fn cookies_for(&self, host: &str, path: &str, https: bool, now: u64) -> Vec<&Cookie> {
        let host = bare_host(host);
        let mut out: Vec<&Cookie> = self
            .cookies
            .iter()
            .filter(|c| {
                if c.host_only {
                    host == c.domain
                } else {
                    domain_matches(&host, &c.domain)
                }
            })
            .filter(|c| path_matches(path, &c.path))
            .filter(|c| https || !c.secure)
            .filter(|c| c.expires.is_none_or(|e| e > now))
            .collect();
        out.sort_by_key(|c| std::cmp::Reverse(c.path.len()));
        out
    }

    /// The names of the cookies that a request to this URL should no longer
    /// have: a server took them back, or their time is long over.
    fn gone_for(&self, host: &str, path: &str, now: u64) -> Vec<&str> {
        let host = bare_host(host);
        let long_over = (self.cookies.iter())
            .filter(|c| c.expires.is_some_and(|when| when + LONG_EXPIRED < now));
        (self.expired.iter().chain(long_over))
            .filter(|c| {
                if c.host_only {
                    host == c.domain
                } else {
                    domain_matches(&host, &c.domain)
                }
            })
            .filter(|c| path_matches(path, &c.path))
            .map(|c| c.name.as_str())
            .collect()
    }

    /// The cookies this host gets on any path, for a browser that keeps its
    /// own jar (it picks by path itself).
    pub fn cookies_for_host(&self, host: &str, https: bool, now: u64) -> Vec<Cookie> {
        let host = bare_host(host);
        self.cookies
            .iter()
            .filter(|c| {
                if c.host_only {
                    host == c.domain
                } else {
                    domain_matches(&host, &c.domain)
                }
            })
            .filter(|c| https || !c.secure)
            .filter(|c| c.expires.is_none_or(|e| e > now))
            .cloned()
            .collect()
    }

    /// The request with the jar's cookies for its URL: a cookie the request
    /// already carries takes the jar's value, the others are appended, and
    /// cookies the jar does not know are left alone. A name the jar has for
    /// two paths is sent twice, the longer path first, as browsers do. A
    /// cookie the server took back is left out. Unchanged when the jar has
    /// nothing for this URL.
    pub fn apply(&self, request: &[u8], host: &str, https: bool, now: u64) -> Vec<u8> {
        self.apply_some(request, host, https, now, |_| true)
    }

    /// [`apply`](Self::apply) with only the cookies `wanted` by name.
    pub fn apply_some(
        &self,
        request: &[u8],
        host: &str,
        https: bool,
        now: u64,
        wanted: impl Fn(&str) -> bool,
    ) -> Vec<u8> {
        let parts = webprobe_support::util::parse_http(request);
        let mut jar = self.cookies_for(host, &parts.path, https, now);
        jar.retain(|c| wanted(&c.name));
        let mut gone = self.gone_for(host, &parts.path, now);
        gone.retain(|name| wanted(name) && jar.iter().all(|c| c.name != *name));
        if jar.is_empty() && gone.is_empty() {
            return request.to_vec();
        }
        let existing =
            webprobe_support::util::get_header(&parts.headers, "Cookie").unwrap_or_default();
        // Only the values of the jar's cookies change: the rest of the header
        // stays as written, also what is no cookie (a payload with a `;`).
        let mut pieces: Vec<String> = existing.split(';').map(str::to_string).collect();
        while pieces.last().is_some_and(|p| p.trim().is_empty()) {
            pieces.pop();
        }
        let sent = pieces.len();
        pieces.retain(|p| {
            let name = p.split_once('=').map_or("", |(name, _)| name.trim());
            !gone.contains(&name)
        });
        if jar.is_empty() && pieces.len() == sent {
            return request.to_vec();
        }
        if jar.is_empty() && pieces.is_empty() {
            return webprobe_support::util::remove_header(request, "Cookie");
        }
        // The first one may have followed a cookie that is gone.
        if pieces.len() < sent
            && let Some(first) = pieces.first_mut()
        {
            *first = first.trim_start().to_string();
        }
        // Where the next pair of a name is looked for: after the one before.
        let mut after: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
        for c in &jar {
            let name = c.name.as_str();
            let from = after.get(name).copied();
            let start = from.unwrap_or(0);
            // The name with the blank before it.
            let held = (pieces[start..].iter().enumerate()).find_map(|(i, p)| {
                let (written, _) = p.split_once('=')?;
                (written.trim() == name).then(|| (start + i, written.to_string()))
            });
            let at = match (held, from) {
                (Some((at, written)), _) => {
                    pieces[at] = format!("{written}={}", c.value);
                    at
                }
                // The request has fewer of this name than the jar.
                (None, Some(from)) => {
                    pieces.insert(from, format!(" {name}={}", c.value));
                    for place in after.values_mut().filter(|place| **place > from) {
                        *place += 1;
                    }
                    from
                }
                (None, None) => {
                    let space = if pieces.is_empty() { "" } else { " " };
                    pieces.push(format!("{space}{name}={}", c.value));
                    pieces.len() - 1
                }
            };
            after.insert(name, at + 1);
        }
        let value = pieces.join(";");
        webprobe_support::util::replace_or_add_header(request, "Cookie", &value)
    }

    /// Whether the jar changes no request.
    pub fn is_empty(&self) -> bool {
        self.cookies.is_empty() && self.expired.is_empty()
    }

    /// Drop cookies whose time has passed.
    pub fn purge_expired(&mut self, now: u64) {
        self.cookies.retain(|c| c.expires.is_none_or(|e| e > now));
    }

    pub fn updates_from(&self, tool: &str) -> bool {
        self.update_from.iter().any(|t| t == tool)
    }

    pub fn applies_to(&self, tool: &str) -> bool {
        self.apply_to.iter().any(|t| t == tool)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    #[test]
    fn stores_by_domain_path_and_name_and_replaces_same_key() {
        let mut jar = CookieJar::default();
        assert!(jar.set_cookie(
            "shop.example.com:8443",
            "/account/login",
            "sid=one; Path=/; Secure; HttpOnly",
            NOW
        ));
        assert!(jar.set_cookie("shop.example.com", "/account/login", "theme=dark", NOW));
        assert!(jar.set_cookie("shop.example.com", "/x", "sid=two; Path=/", NOW));
        assert_eq!(jar.cookies.len(), 2);
        let sid = jar.cookies.iter().find(|c| c.name == "sid").unwrap();
        assert_eq!(
            (
                sid.value.as_str(),
                sid.domain.as_str(),
                sid.host_only,
                sid.path.as_str(),
                sid.secure
            ),
            ("two", "shop.example.com", true, "/", false)
        );
        // Default path is the request path's directory.
        assert_eq!(
            jar.cookies.iter().find(|c| c.name == "theme").unwrap().path,
            "/account"
        );
        assert_eq!(
            [
                default_path("/"),
                default_path("/a"),
                default_path("/a/b?x=1"),
                default_path("")
            ],
            ["/", "/", "/a", "/"]
        );
        // No name, or no '=' at all: rejected.
        assert!(!jar.set_cookie("shop.example.com", "/", "=v", NOW));
        assert!(!jar.set_cookie("shop.example.com", "/", "novalue", NOW));
    }

    #[test]
    fn a_cookie_for_a_public_suffix_is_rejected() {
        assert!(is_public_suffix("co.uk") && is_public_suffix("com"));
        assert!(is_public_suffix("github.io"));
        assert!(!is_public_suffix("example.co.uk") && !is_public_suffix("example.com"));
        let mut jar = CookieJar::default();
        let host = "shop.example.co.uk";
        assert!(!jar.set_cookie(host, "/", "evil=1; Domain=co.uk", NOW));
        assert!(!jar.set_cookie(host, "/", "evil2=1; Domain=.uk", NOW));
        assert!(jar.set_cookie(host, "/", "ok=1; Domain=example.co.uk", NOW));
        assert!(jar.cookies_for("victim.co.uk", "/", true, NOW).is_empty());
        assert_eq!(
            jar.cookies_for("other.example.co.uk", "/", true, NOW).len(),
            1
        );
    }

    #[test]
    fn domain_attribute_must_cover_the_setting_host() {
        let mut jar = CookieJar::default();
        assert!(jar.set_cookie("a.example.com", "/", "wide=1; Domain=.example.com", NOW));
        assert!(!jar.set_cookie("a.example.com", "/", "evil=1; Domain=other.test", NOW));
        assert!(!jar.set_cookie("example.com", "/", "sub=1; Domain=a.example.com", NOW));
        // A domain cookie reaches sibling subdomains; a host-only one does not.
        assert!(jar.set_cookie("a.example.com", "/", "narrow=1", NOW));
        let names = |jar: &CookieJar, host: &str| {
            jar.cookies_for(host, "/", true, NOW)
                .iter()
                .map(|c| c.name.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(names(&jar, "b.example.com"), ["wide"]);
        assert_eq!(names(&jar, "a.example.com"), ["wide", "narrow"]);
        assert!(names(&jar, "notexample.com").is_empty());
        assert!(
            domain_matches("a.b.test", "b.test")
                && !domain_matches("ab.test", "b.test")
                && !domain_matches("10.0.0.1", "0.0.1")
        );
    }

    #[test]
    fn path_secure_and_expiry_decide_what_is_sent() {
        let mut jar = CookieJar::default();
        jar.set_cookie("h.test", "/", "root=1; Path=/", NOW);
        jar.set_cookie("h.test", "/", "admin=1; Path=/admin", NOW);
        jar.set_cookie("h.test", "/", "tls=1; Path=/; Secure", NOW);
        jar.set_cookie("h.test", "/", "short=1; Path=/; Max-Age=60", NOW);
        jar.set_cookie(
            "h.test",
            "/",
            "dated=1; Path=/; Expires=Wed, 21 Oct 2099 07:28:00 GMT",
            NOW,
        );
        let names = |path: &str, https: bool, now: u64| {
            jar.cookies_for("h.test", path, https, now)
                .iter()
                .map(|c| c.name.as_str())
                .collect::<Vec<_>>()
        };
        assert_eq!(names("/", false, NOW), ["root", "short", "dated"]);
        // Longest path first; /administrator is not under /admin.
        assert_eq!(
            names("/admin/users?x=1", true, NOW),
            ["admin", "root", "tls", "short", "dated"]
        );
        assert_eq!(
            names("/administrator", false, NOW),
            ["root", "short", "dated"]
        );
        assert_eq!(names("/", false, NOW + 61), ["root", "dated"]);
        assert!(
            path_matches("/a/b", "/a")
                && path_matches("/a", "/a")
                && path_matches("/a/b", "/a/")
                && !path_matches("/ab", "/a")
        );
    }

    #[test]
    fn expired_set_cookie_deletes_and_dates_parse() {
        let mut jar = CookieJar::default();
        jar.set_cookie("h.test", "/", "sid=1; Path=/", NOW);
        assert!(jar.set_cookie(
            "h.test",
            "/",
            "sid=gone; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
            NOW
        ));
        assert!(jar.cookies.is_empty());
        jar.set_cookie("h.test", "/", "sid=1; Path=/; Max-Age=10", NOW);
        assert!(jar.set_cookie("h.test", "/", "sid=1; Path=/; Max-Age=0", NOW));
        assert!(jar.cookies.is_empty());
        assert_eq!(parse_http_date("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        assert_eq!(
            parse_http_date("Wed, 21 Oct 2015 07:28:00 GMT"),
            Some(1_445_412_480)
        );
        assert_eq!(
            parse_http_date("Wednesday, 21-Oct-15 07:28:00 GMT"),
            Some(1_445_412_480)
        );
        assert_eq!(parse_http_date("not a date"), None);
        // Max-Age beats Expires.
        jar.set_cookie(
            "h.test",
            "/",
            "both=1; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=100",
            NOW,
        );
        assert_eq!(jar.cookies[0].expires, Some(NOW + 100));
        jar.purge_expired(NOW + 101);
        assert!(jar.cookies.is_empty());
    }

    #[test]
    fn apply_updates_known_cookies_and_appends_the_rest() {
        let mut jar = CookieJar::default();
        let resp = b"HTTP/1.1 200 OK\r\nSet-Cookie: session=fresh; Path=/\r\nSet-Cookie: csrf=tok; Path=/\r\nSet-Cookie: bad=1; Domain=evil.test\r\n\r\n";
        assert_eq!(
            jar.update_from_response("app.test:8080", "/login", resp, NOW),
            2
        );
        let req = b"GET /profile HTTP/1.1\r\nHost: app.test:8080\r\nCookie: session=stale; lang=en\r\n\r\n";
        let out = String::from_utf8(jar.apply(req, "app.test:8080", false, NOW)).unwrap();
        assert!(
            out.contains("Cookie: session=fresh; lang=en; csrf=tok\r\n"),
            "{out}"
        );
        // No Cookie header yet: one is added.
        let bare = b"GET / HTTP/1.1\r\nHost: app.test\r\n\r\n";
        let out = String::from_utf8(jar.apply(bare, "app.test", false, NOW)).unwrap();
        assert!(out.contains("Cookie: session=fresh; csrf=tok"), "{out}");
        // A request to a proxy names the whole URL.
        let resp = b"HTTP/1.1 200 OK\r\nSet-Cookie: deep=1\r\n\r\n";
        jar.update_from_response("app.test", "http://app.test/a/b?u=/x", resp, NOW);
        for (target, sent) in [("/a/c?q", true), ("/other?u=/a/", false), ("", false)] {
            let req = format!("GET http://app.test{target} HTTP/1.1\r\nHost: app.test\r\n\r\n");
            let out = String::from_utf8(jar.apply(req.as_bytes(), "app.test", false, NOW)).unwrap();
            assert!(out.contains("session=fresh"), "{out}");
            assert_eq!(out.contains("deep=1"), sent, "{out}");
        }
        // Another host gets nothing and the bytes are untouched.
        let other = b"GET / HTTP/1.1\r\nHost: other.test\r\nCookie: a=1\r\n\r\n";
        assert_eq!(jar.apply(other, "other.test", false, NOW), other.to_vec());
    }

    /// #1810: a browser sends the value as it was set, quotes and all.
    /// #2370: what the server took back does not go out again.
    #[test]
    fn a_cookie_the_server_took_back_leaves_the_request() {
        let request = |cookies: &str| {
            format!("GET /a/b HTTP/1.1\r\nHost: h.test\r\nCookie: {cookies}\r\n\r\n").into_bytes()
        };
        let mut jar = CookieJar::default();
        let applied = |jar: &CookieJar, cookies: &str, host: &str, now: u64| {
            String::from_utf8(jar.apply(&request(cookies), host, true, now)).unwrap()
        };
        jar.set_cookie("h.test", "/", "sid=1; Path=/", NOW);
        jar.set_cookie("h.test", "/", "sid=x; Path=/; Max-Age=0", NOW);
        assert!(jar.cookies.is_empty() && !jar.is_empty());
        for (sent, left) in [
            ("sid=1; a=2; b=3", "Cookie: a=2; b=3\r\n"),
            ("a=2; sid=1", "Cookie: a=2\r\n"),
            ("a=2; b=3", "Cookie: a=2; b=3\r\n"),
        ] {
            let out = applied(&jar, sent, "h.test", NOW);
            assert!(out.contains(left), "{sent}: {out}");
        }
        let out = applied(&jar, "sid=1", "h.test", NOW);
        assert!(
            !out.contains("Cookie") && out.contains("Host: h.test\r\n"),
            "{out}"
        );
        // Of this host only, and until it is set again.
        assert!(applied(&jar, "sid=1", "other.test", NOW).contains("Cookie: sid=1"));
        jar.set_cookie("h.test", "/", "sid=2; Path=/; Max-Age=60", NOW);
        assert!(jar.expired.is_empty());
        assert!(applied(&jar, "sid=1; a=2", "h.test", NOW).contains("Cookie: sid=2; a=2"));
        // Over for a moment only: this clock may be ahead of the server's.
        assert!(applied(&jar, "sid=2", "h.test", NOW + 120).contains("Cookie: sid=2"));
        let later = NOW + 61 + LONG_EXPIRED;
        assert!(!applied(&jar, "sid=2", "h.test", later).contains("Cookie"));
    }

    #[test]
    fn a_quoted_value_keeps_its_quotes() {
        let mut jar = CookieJar::default();
        assert!(jar.set_cookie("h.test", "/", "q=\"a b\"; Path=/", NOW));
        let out = jar.apply(
            b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n",
            "h.test",
            false,
            NOW,
        );
        let out = String::from_utf8(out).unwrap();
        assert!(out.contains("Cookie: q=\"a b\"\r\n"), "{out}");
    }

    /// #1810: one name on two paths is two cookies.
    #[test]
    fn the_same_name_on_two_paths_is_sent_twice() {
        let mut jar = CookieJar::default();
        jar.set_cookie("h.test", "/", "sid=root; Path=/", NOW);
        jar.set_cookie("h.test", "/", "sid=admin; Path=/admin", NOW);
        jar.set_cookie("h.test", "/", "x=1; Path=/", NOW);
        let sent = |path: &str, cookie: &str| {
            let cookie = if cookie.is_empty() {
                String::new()
            } else {
                format!("Cookie: {cookie}\r\n")
            };
            let req = format!("GET {path} HTTP/1.1\r\nHost: h.test\r\n{cookie}\r\n");
            let out = String::from_utf8(jar.apply(req.as_bytes(), "h.test", false, NOW)).unwrap();
            let line = out.lines().find(|l| l.starts_with("Cookie: ")).unwrap();
            line["Cookie: ".len()..].to_string()
        };
        assert_eq!(sent("/admin", ""), "sid=admin; sid=root; x=1");
        assert_eq!(sent("/", ""), "sid=root; x=1");
        // Each takes the place of the one the request has; a pair of its own
        // and a word without a value stay.
        assert_eq!(
            sent("/admin", "a=1; sid=old; flag; x=0"),
            "a=1; sid=admin; sid=root; flag; x=1"
        );
        assert_eq!(
            sent("/admin", "sid=old; a=1; sid=older"),
            "sid=admin; a=1; sid=root; x=1"
        );
    }

    /// #1810: a new name on every response does not fill the jar.
    #[test]
    fn a_site_keeps_a_bounded_number_of_cookies() {
        let mut jar = CookieJar::default();
        jar.set_cookie("other.test", "/", "stays=1", NOW);
        jar.set_cookie("a.site.test", "/", "short=1; Max-Age=5", NOW);
        for i in 0..MAX_SITE_COOKIES {
            let host = if i % 2 == 0 {
                "a.site.test"
            } else {
                "b.site.test"
            };
            jar.set_cookie(host, "/", &format!("n{i}=1"), NOW + 10);
        }
        // The expired one made room: nothing else had to go.
        assert_eq!(jar.cookies.len(), MAX_SITE_COOKIES + 1);
        assert!(jar.cookies.iter().any(|c| c.name == "n0"));
        jar.set_cookie("a.site.test", "/", "new=1", NOW + 10);
        assert_eq!(jar.cookies.len(), MAX_SITE_COOKIES + 1);
        let has = |name: &str| jar.cookies.iter().any(|c| c.name == name);
        assert!(has("stays") && has("new") && has("n1") && !has("n0"));
        assert_eq!(site_of("a.b.example.co.uk"), "example.co.uk");
        assert_eq!(site_of("10.0.0.1"), "10.0.0.1");
        assert_eq!(site_of("localhost"), "localhost");
    }

    #[test]
    fn defaults_follow_burp() {
        let jar = CookieJar::default();
        assert!(jar.updates_from("Proxy") && !jar.updates_from("Repeater"));
        assert!(jar.applies_to("Scanner") && !jar.applies_to("Proxy"));
    }
}
