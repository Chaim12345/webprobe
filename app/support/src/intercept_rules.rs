// Proxy request and response interception rules.
//
// Burp decides which messages the Intercept tab holds with two ordered rule
// tables (Settings > Tools > Proxy > Request / Response interception rules): each row has
// an operator (And / Or, ignored on the first enabled row), a match type, a
// relationship and a condition, and the enabled rows are combined top to
// bottom. The defaults are Burp's: only "File extension does not match
// (^gif$|^jpg$|...)" is ticked.

use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv6Addr};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Operator {
    And,
    Or,
}

/// What a rule looks at. The regex kinds match case-insensitively. Headers,
/// body and cookies are those of the message the table is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Kind {
    DomainName,
    Url,
    FileExtension,
    HttpMethod,
    AnyHeader,
    Body,
    /// "Request | Contains parameters".
    HasParameters,
    /// "URL | Is in target scope".
    InScope,
    /// The address the request goes to, in a range ([`IpRange`]).
    IpAddress,
    /// "Is HTTP", negated "Is HTTPS".
    Protocol,
    CookieName,
    CookieValue,
    ParamName,
    ParamValue,
    /// The port of the proxy listener the request came in on.
    ListenerPort,
    /// The rest are for responses only, first what looks at the request.
    RequestHeader,
    RequestBody,
    RequestCookieName,
    RequestCookieValue,
    MimeText,
    MimeMedia,
    PageTitle,
    ContentType,
    StatusCode,
    /// "Request | Was modified".
    WasModified,
    /// "Request | Was intercepted".
    WasIntercepted,
}

impl Kind {
    /// The kinds of the request table.
    pub const REQUEST: [Kind; 15] = [
        Kind::DomainName,
        Kind::IpAddress,
        Kind::Protocol,
        Kind::HttpMethod,
        Kind::Url,
        Kind::InScope,
        Kind::FileExtension,
        Kind::HasParameters,
        Kind::CookieName,
        Kind::CookieValue,
        Kind::AnyHeader,
        Kind::Body,
        Kind::ParamName,
        Kind::ParamValue,
        Kind::ListenerPort,
    ];

    /// The kinds of the response table. "Any header" and "Body" look at the
    /// response there.
    pub const RESPONSE: [Kind; 26] = [
        Kind::DomainName,
        Kind::IpAddress,
        Kind::Protocol,
        Kind::HttpMethod,
        Kind::Url,
        Kind::InScope,
        Kind::FileExtension,
        Kind::HasParameters,
        Kind::WasModified,
        Kind::WasIntercepted,
        Kind::CookieName,
        Kind::RequestCookieName,
        Kind::CookieValue,
        Kind::RequestCookieValue,
        Kind::AnyHeader,
        Kind::RequestHeader,
        Kind::Body,
        Kind::RequestBody,
        Kind::ParamName,
        Kind::ParamValue,
        Kind::StatusCode,
        Kind::ContentType,
        Kind::MimeText,
        Kind::MimeMedia,
        Kind::PageTitle,
        Kind::ListenerPort,
    ];

    /// Burp's "Match type" column.
    pub fn match_type(self) -> &'static str {
        match self {
            Kind::DomainName => "Domain name",
            Kind::Url | Kind::InScope => "URL",
            Kind::FileExtension => "File extension",
            Kind::HttpMethod => "HTTP method",
            Kind::IpAddress => "IP address",
            Kind::Protocol => "Protocol",
            Kind::CookieName | Kind::RequestCookieName => "Cookie name",
            Kind::CookieValue | Kind::RequestCookieValue => "Cookie value",
            Kind::ParamName => "Param name",
            Kind::ParamValue => "Param value",
            Kind::ListenerPort => "Listener port",
            Kind::MimeText | Kind::MimeMedia => "MIME type",
            Kind::PageTitle => "Page title",
            Kind::AnyHeader | Kind::RequestHeader => "Any header",
            Kind::Body | Kind::RequestBody => "Body",
            Kind::HasParameters | Kind::WasModified | Kind::WasIntercepted => "Request",
            Kind::ContentType => "Content type header",
            Kind::StatusCode => "Status code",
        }
    }

    /// Burp's "Relationship" column for this kind and sense.
    pub fn relationship(self, negate: bool) -> &'static str {
        match (self, negate) {
            (Kind::HasParameters, false) => "Contains parameters",
            (Kind::HasParameters, true) => "Does not contain parameters",
            (Kind::InScope, false) => "Is in target scope",
            (Kind::InScope, true) => "Is not in target scope",
            (Kind::WasModified, false) => "Was modified",
            (Kind::WasModified, true) => "Was not modified",
            (Kind::WasIntercepted, false) => "Was intercepted",
            (Kind::WasIntercepted, true) => "Was not intercepted",
            (Kind::IpAddress, false) => "Is in range",
            (Kind::IpAddress, true) => "Is not in range",
            (Kind::Protocol, false) => "Is HTTP",
            (Kind::Protocol, true) => "Is HTTPS",
            (Kind::MimeText, false) => "Is text",
            (Kind::MimeText, true) => "Is not text",
            (Kind::MimeMedia, false) => "Is media",
            (Kind::MimeMedia, true) => "Is not media",
            (
                Kind::RequestHeader
                | Kind::RequestBody
                | Kind::RequestCookieName
                | Kind::RequestCookieValue,
                negate,
            ) => {
                if negate {
                    "In request does not match"
                } else {
                    "In request matches"
                }
            }
            (_, false) => "Matches",
            (_, true) => "Does not match",
        }
    }

    /// Whether the rule has a condition: a regex, or a range of addresses.
    pub fn takes_condition(self) -> bool {
        !matches!(
            self,
            Kind::HasParameters
                | Kind::InScope
                | Kind::WasModified
                | Kind::WasIntercepted
                | Kind::Protocol
                | Kind::MimeText
                | Kind::MimeMedia
        )
    }

    /// Label for the kind chooser.
    pub fn label(self) -> &'static str {
        match self {
            Kind::HasParameters => "Request (parameters)",
            Kind::InScope => "URL (target scope)",
            Kind::WasModified => "Request (modified)",
            Kind::WasIntercepted => "Request (intercepted)",
            Kind::RequestHeader => "Any header (request)",
            Kind::RequestBody => "Body (request)",
            Kind::RequestCookieName => "Cookie name (request)",
            Kind::RequestCookieValue => "Cookie value (request)",
            Kind::MimeText => "MIME type (text)",
            Kind::MimeMedia => "MIME type (media)",
            other => other.match_type(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct InterceptRule {
    pub enabled: bool,
    pub operator: Operator,
    pub kind: Kind,
    pub negate: bool,
    #[serde(default)]
    pub condition: String,
}

/// Addresses as Burp's "IP address" rules name them: each of the four numbers
/// may be a range, and a prefix length may follow (`10.0.0.0/8`,
/// `192.168.1-5.0-255`). Also an IPv6 address, with or without a prefix
/// length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpRange {
    V4([(u8, u8); 4]),
    V6 { network: u128, mask: u128 },
}

impl IpRange {
    pub fn parse(text: &str) -> Option<IpRange> {
        let text = text.trim();
        let (address, prefix) = match text.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix.parse::<u32>().ok()?)),
            None => (text, None),
        };
        if address.contains(':') {
            let host_bits = 128u32.checked_sub(prefix.unwrap_or(128))?;
            let mask = u128::MAX.checked_shl(host_bits).unwrap_or(0);
            let network = u128::from(address.parse::<Ipv6Addr>().ok()?) & mask;
            return Some(IpRange::V6 { network, mask });
        }
        let prefix = prefix.unwrap_or(32);
        let mut out = [(0, 0); 4];
        let mut numbers = address.split('.');
        for (at, slot) in (0u32..).zip(&mut out) {
            let number = numbers.next()?;
            let (low, high) = number.split_once('-').unwrap_or((number, number));
            let (low, high) = (low.parse::<u8>().ok()?, high.parse::<u8>().ok()?);
            // The bits of this number that the prefix leaves open.
            let open = u8::MAX
                .checked_shr(prefix.saturating_sub(8 * at).min(8))
                .unwrap_or(0);
            *slot = (low & !open, high | open);
            if low > high {
                return None;
            }
        }
        (prefix <= 32 && numbers.next().is_none()).then_some(IpRange::V4(out))
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self, ip.to_canonical()) {
            (IpRange::V4(numbers), IpAddr::V4(ip)) => (numbers.iter().zip(ip.octets()))
                .all(|((low, high), number)| (*low..=*high).contains(&number)),
            (IpRange::V6 { network, mask }, IpAddr::V6(ip)) => u128::from(ip) & mask == *network,
            _ => false,
        }
    }
}

/// Burp's default request interception rules.
pub fn defaults() -> Vec<InterceptRule> {
    vec![
        InterceptRule {
            enabled: true,
            operator: Operator::And,
            kind: Kind::FileExtension,
            negate: true,
            condition: "(^gif$|^jpg$|^png$|^css$|^js$|^ico$|^svg$|^eot$|^woff$|^woff2$|^ttf$)"
                .into(),
        },
        InterceptRule {
            enabled: false,
            operator: Operator::Or,
            kind: Kind::HasParameters,
            negate: false,
            condition: String::new(),
        },
        InterceptRule {
            enabled: false,
            operator: Operator::Or,
            kind: Kind::HttpMethod,
            negate: true,
            condition: "(get|post)".into(),
        },
        InterceptRule {
            enabled: false,
            operator: Operator::And,
            kind: Kind::InScope,
            negate: false,
            condition: String::new(),
        },
    ]
}

/// Burp's default response interception rules (the "status code" row is off,
/// as in Burp 2026.11.3's `ProjectDefaults.json`).
pub fn response_defaults() -> Vec<InterceptRule> {
    let row = |enabled, operator, kind, negate, condition: &str| InterceptRule {
        enabled,
        operator,
        kind,
        negate,
        condition: condition.into(),
    };
    vec![
        row(true, Operator::Or, Kind::ContentType, false, "text"),
        row(false, Operator::Or, Kind::WasModified, false, ""),
        row(false, Operator::Or, Kind::WasIntercepted, false, ""),
        row(false, Operator::And, Kind::StatusCode, true, "^304$"),
        row(false, Operator::And, Kind::InScope, false, ""),
    ]
}

/// What the rules can see of a message.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Facts {
    pub domain: String,
    pub url: String,
    pub method: String,
    /// Extension of the URL's file name, without the dot; empty for none.
    pub extension: String,
    /// The header block as text.
    pub headers: String,
    pub body: String,
    pub has_parameters: bool,
    pub in_scope: bool,
    /// Of a response: its `Content-Type` and status code, and what happened
    /// to its request in the proxy.
    pub content_type: String,
    pub status: String,
    pub request_modified: bool,
    pub request_intercepted: bool,
    pub request_headers: String,
    pub request_body: String,
    pub request_cookies: Vec<(String, String)>,
    pub is_text: bool,
    pub is_media: bool,
    pub title: String,
    /// Where the request goes; None when it is not known, as behind an
    /// upstream proxy.
    pub ip: Option<IpAddr>,
    pub https: bool,
    pub listener_port: u16,
    /// Names and values of the message's cookies, and of the request's
    /// parameters.
    pub cookies: Vec<(String, String)>,
    pub parameters: Vec<(String, String)>,
}

/// The file extension of a request target: the part after the last dot of
/// the last path segment, query and fragment ignored.
pub fn extension_of(target: &str) -> String {
    let path = target.split(['?', '#']).next().unwrap_or(target);
    let name = path.rsplit('/').next().unwrap_or(path);
    name.rsplit_once('.')
        .map(|(_, e)| e.to_string())
        .unwrap_or_default()
}

/// A rule's condition, ready to use.
#[derive(Clone)]
enum Condition {
    Text(regex::Regex),
    Range(IpRange),
}

impl InterceptRule {
    /// None for a kind without a condition, or for one that cannot be used.
    fn compiled(&self) -> Option<Condition> {
        if !self.kind.takes_condition() {
            return None;
        }
        if self.kind == Kind::IpAddress {
            return IpRange::parse(&self.condition).map(Condition::Range);
        }
        regex::RegexBuilder::new(&self.condition)
            .case_insensitive(true)
            .dot_matches_new_line(true)
            .build()
            .ok()
            .map(Condition::Text)
    }

    /// Whether the condition can be used. One that cannot matches nothing.
    pub fn condition_is_valid(&self) -> bool {
        !self.kind.takes_condition() || self.compiled().is_some()
    }

    /// Whether this single rule holds. `condition` is its own, compiled; one
    /// that does not compile matches nothing.
    fn holds(&self, condition: Option<&Condition>, f: &Facts) -> bool {
        let hit = |text: &str| matches!(condition, Some(Condition::Text(re)) if re.is_match(text));
        let name = |list: &[(String, String)]| list.iter().any(|(name, _)| hit(name));
        let value = |list: &[(String, String)]| list.iter().any(|(_, value)| hit(value));
        let positive = match self.kind {
            Kind::DomainName => hit(&f.domain),
            Kind::Url => hit(&f.url),
            Kind::FileExtension => hit(&f.extension),
            Kind::HttpMethod => hit(&f.method),
            Kind::AnyHeader => hit(&f.headers),
            Kind::Body => hit(&f.body),
            Kind::ContentType => hit(&f.content_type),
            Kind::StatusCode => hit(&f.status),
            Kind::HasParameters => f.has_parameters,
            Kind::InScope => f.in_scope,
            Kind::WasModified => f.request_modified,
            Kind::WasIntercepted => f.request_intercepted,
            Kind::IpAddress => match (condition, f.ip) {
                (Some(Condition::Range(range)), Some(ip)) => range.contains(ip),
                _ => false,
            },
            Kind::Protocol => !f.https,
            Kind::CookieName => name(&f.cookies),
            Kind::CookieValue => value(&f.cookies),
            Kind::ParamName => name(&f.parameters),
            Kind::ParamValue => value(&f.parameters),
            Kind::ListenerPort => hit(&f.listener_port.to_string()),
            Kind::RequestHeader => hit(&f.request_headers),
            Kind::RequestBody => hit(&f.request_body),
            Kind::RequestCookieName => name(&f.request_cookies),
            Kind::RequestCookieValue => value(&f.request_cookies),
            Kind::MimeText => f.is_text,
            Kind::MimeMedia => f.is_media,
            Kind::PageTitle => hit(&f.title),
        };
        positive != self.negate
    }
}

/// The interception rules with each condition compiled once, when the
/// table is edited. Requests never compile a pattern.
#[derive(Clone, Default)]
pub struct CompiledInterceptRules {
    rules: Vec<InterceptRule>,
    conditions: Vec<Option<Condition>>,
}

impl CompiledInterceptRules {
    pub fn new(rules: Vec<InterceptRule>) -> Self {
        let conditions = rules
            .iter()
            .map(|r| r.enabled.then(|| r.compiled()).flatten())
            .collect();
        Self { rules, conditions }
    }

    pub fn rules(&self) -> &[InterceptRule] {
        &self.rules
    }

    pub fn into_rules(self) -> Vec<InterceptRule> {
        self.rules
    }

    pub fn push(&mut self, rule: InterceptRule) {
        self.rules.push(rule);
        *self = Self::new(std::mem::take(&mut self.rules));
    }

    pub fn clear(&mut self) {
        self.rules.clear();
        self.conditions.clear();
    }

    /// Whether an enabled rule looks at `kind`: what costs something to
    /// gather is gathered only then.
    pub fn looks_at(&self, kind: Kind) -> bool {
        self.rules.iter().any(|r| r.enabled && r.kind == kind)
    }

    /// Whether the message should be held: the enabled rules combined top to
    /// bottom with their operators (the first enabled rule's operator is
    /// ignored). With no enabled rule every message is held.
    pub fn should_intercept(&self, facts: &Facts) -> bool {
        let mut result: Option<bool> = None;
        for (rule, condition) in self.rules.iter().zip(&self.conditions) {
            if !rule.enabled {
                continue;
            }
            let v = rule.holds(condition.as_ref(), facts);
            result = Some(match (result, rule.operator) {
                (None, _) => v,
                (Some(acc), Operator::And) => acc && v,
                (Some(acc), Operator::Or) => acc || v,
            });
        }
        result.unwrap_or(true)
    }
}

impl std::ops::Deref for CompiledInterceptRules {
    type Target = [InterceptRule];

    fn deref(&self) -> &Self::Target {
        &self.rules
    }
}

impl From<Vec<InterceptRule>> for CompiledInterceptRules {
    fn from(rules: Vec<InterceptRule>) -> Self {
        Self::new(rules)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn should_intercept(rules: &[InterceptRule], facts: &Facts) -> bool {
        CompiledInterceptRules::new(rules.to_vec()).should_intercept(facts)
    }

    fn facts(method: &str, target: &str) -> Facts {
        Facts {
            domain: "app.test".into(),
            url: format!("http://app.test{target}"),
            method: method.into(),
            extension: extension_of(target),
            has_parameters: target.contains('?'),
            ..Default::default()
        }
    }

    #[test]
    fn defaults_hold_everything_except_static_file_types() {
        let rules = defaults();
        assert_eq!(rules.iter().filter(|r| r.enabled).count(), 1);
        for held in [
            "/login",
            "/api/users?id=app.js",
            "/assets/site.css.map",
            "/",
        ] {
            assert!(should_intercept(&rules, &facts("GET", held)), "{held}");
        }
        for skipped in [
            "/assets/site.CSS?version=2",
            "/app.js#main",
            "/logo.png",
            "/f.woff2",
        ] {
            assert!(
                !should_intercept(&rules, &facts("GET", skipped)),
                "{skipped}"
            );
        }
        assert_eq!(
            [
                extension_of("/a/b.tar.gz?x=1.png"),
                extension_of("/a.b/c"),
                extension_of("/x.JS")
            ],
            ["gz", "", "JS"]
        );
    }

    #[test]
    fn rows_combine_top_to_bottom_with_their_operators() {
        let mut rules = defaults();
        // File extension rule AND "URL is in target scope".
        rules[3].enabled = true;
        let mut f = facts("GET", "/login");
        assert!(!should_intercept(&rules, &f));
        f.in_scope = true;
        assert!(should_intercept(&rules, &f));
        // Add "OR HTTP method does not match (get|post)": a PUT to a .png is
        // held even though the extension rule alone would skip it...
        rules[3].enabled = false;
        rules[2].enabled = true;
        assert!(should_intercept(&rules, &facts("PUT", "/logo.png")));
        assert!(!should_intercept(&rules, &facts("get", "/logo.png")));
        // ...and with the scope rule ANDed after it, order matters:
        // (ext OR method) AND scope.
        rules[3].enabled = true;
        assert!(!should_intercept(&rules, &facts("PUT", "/logo.png")));
        // The first enabled row's operator is ignored.
        let only_or = vec![InterceptRule {
            enabled: true,
            operator: Operator::Or,
            kind: Kind::HasParameters,
            negate: false,
            condition: String::new(),
        }];
        assert!(should_intercept(&only_or, &facts("GET", "/s?q=1")));
        assert!(!should_intercept(&only_or, &facts("GET", "/s")));
        // No enabled rule: hold everything.
        assert!(should_intercept(&[], &facts("GET", "/logo.png")));
    }

    struct One(InterceptRule);
    impl One {
        fn hit(self, f: &Facts) -> bool {
            should_intercept(&[self.0], f)
        }
    }

    #[test]
    fn regex_kinds_match_case_insensitively_and_bad_patterns_never_match() {
        let rule = |kind, negate, condition: &str| {
            One(InterceptRule {
                enabled: true,
                operator: Operator::And,
                kind,
                negate,
                condition: condition.into(),
            })
        };
        let mut f = facts("POST", "/admin/save");
        f.headers = "Host: app.test\r\nX-Requested-With: XMLHttpRequest\r\n".into();
        f.body = "name=a&ROLE=admin".into();
        assert!(rule(Kind::DomainName, false, "^APP\\.").hit(&f));
        assert!(rule(Kind::Url, false, "/admin/").hit(&f));
        assert!(rule(Kind::AnyHeader, false, "xmlhttprequest").hit(&f));
        assert!(rule(Kind::Body, false, "role=admin").hit(&f));
        assert!(rule(Kind::HttpMethod, true, "(get|head)").hit(&f));
        assert!(!rule(Kind::Url, false, "(unclosed").hit(&f));
        assert!(rule(Kind::Url, true, "(unclosed").hit(&f));
        assert_eq!(
            (Kind::InScope.match_type(), Kind::InScope.relationship(true)),
            ("URL", "Is not in target scope")
        );
        assert_eq!(
            (
                Kind::FileExtension.match_type(),
                Kind::FileExtension.relationship(true)
            ),
            ("File extension", "Does not match")
        );
        assert!(!Kind::HasParameters.takes_condition() && Kind::Body.takes_condition());
    }

    #[test]
    fn address_ranges_are_read_as_burp_reads_them() {
        for (range, inside, outside) in [
            ("10.1.2.3", "10.1.2.3", "10.1.2.4"),
            ("10.0.0.0/8", "10.200.1.1", "11.0.0.1"),
            ("172.16.0.0/12", "172.31.255.1", "172.32.0.1"),
            ("192.168.1-5.0-99", "192.168.3.99", "192.168.3.100"),
            ("0.0.0.0/0", "8.8.8.8", "::1"),
            ("127.0.0.1", "::ffff:127.0.0.1", "127.0.0.2"),
            ("fd00::/8", "fd12::1", "fe80::1"),
            ("::1", "::1", "::2"),
            ("::/0", "2001:db8::1", "10.0.0.1"),
        ] {
            let parsed = IpRange::parse(range).unwrap();
            assert!(parsed.contains(inside.parse().unwrap()), "{range} {inside}");
            assert!(
                !parsed.contains(outside.parse().unwrap()),
                "{range} {outside}"
            );
        }
        for bad in [
            "",
            "10.0.0",
            "10.0.0.0.1",
            "10.0.0.256",
            "10.0.0.9-1",
            "10.0.0.0/33",
            "::/129",
            "a.b.c.d",
        ] {
            assert_eq!(IpRange::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_condition_that_cannot_be_used_is_told_from_one_that_can() {
        let rule = |kind, condition: &str| InterceptRule {
            enabled: true,
            operator: Operator::And,
            kind,
            negate: false,
            condition: condition.into(),
        };
        assert!(rule(Kind::IpAddress, "10.0.0.0/8").condition_is_valid());
        assert!(!rule(Kind::IpAddress, "^10[.]").condition_is_valid());
        assert!(!rule(Kind::Url, "(").condition_is_valid());
        assert!(rule(Kind::Protocol, "(").condition_is_valid(), "has none");
    }

    #[test]
    fn compiled_rules_match_the_free_check_and_follow_edits() {
        let rules = defaults();
        let http = facts("GET", "/app/page");
        let image = facts("GET", "/img/logo.png?x=1");
        let compiled = CompiledInterceptRules::new(rules.clone());
        assert_eq!(
            compiled.should_intercept(&http),
            should_intercept(&rules, &http)
        );
        assert_eq!(
            compiled.should_intercept(&image),
            should_intercept(&rules, &image)
        );
        assert!(compiled.should_intercept(&http), "default holds a page");
        assert!(!compiled.should_intercept(&image), "default skips images");

        let mut edited = rules.clone();
        edited[0].enabled = false;
        edited[1].enabled = true;
        let recompiled = CompiledInterceptRules::new(edited.clone());
        assert_eq!(
            recompiled.should_intercept(&http),
            should_intercept(&edited, &http)
        );
        // push/clear recompile in place.
        let mut live = CompiledInterceptRules::new(rules);
        live.clear();
        live.push(InterceptRule {
            enabled: true,
            operator: Operator::And,
            kind: Kind::Url,
            negate: true,
            condition: "^https://".into(),
        });
        assert!(live.should_intercept(&http), "only https is held");
    }
}
