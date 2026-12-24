// Split from net.rs (L5, issue #35). Bodies unchanged; visibility promoted
// to pub where siblings across the split need access.

/// The include pattern that matches nothing, added where a scope read from a
/// Burp options file has no enabled include (#751 J2). [`ScopeRules::admits_nothing`]
/// treats it as the absence of an include, so the in-scope history can say why
/// it is empty instead of showing a blank table (#915).
pub const NEVER_MATCHING: &str = "[^\\s\\S]";

/// Target scope entry. Include=false excludes a matching location.
#[derive(Clone, PartialEq, Eq)]
pub struct ScopeRule {
    pub enabled: bool,
    pub include: bool,
    pub pattern: String,
    pub is_regex: bool,
}

impl ScopeRule {
    pub fn include(pattern: impl Into<String>, is_regex: bool) -> Self {
        Self {
            enabled: true,
            include: true,
            pattern: pattern.into(),
            is_regex,
        }
    }
}

/// The protocol an advanced scope rule applies to (Burp's `burp.Zik7.ZcT`
/// index: 0 any, 1 HTTP, 2 HTTPS; build 51467).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ScopeProtocol {
    #[default]
    Any,
    Http,
    Https,
    /// A name that is none of the three (a hand-edited file). Not offered in
    /// the rule table. An include rule with it matches nothing; an exclude
    /// rule with it matches every protocol, so neither widens the scope.
    Unknown,
}

impl ScopeProtocol {
    pub const ALL: [ScopeProtocol; 3] = [Self::Any, Self::Http, Self::Https];

    /// The name shown in the rule table.
    pub fn label(self) -> &'static str {
        match self {
            Self::Any => "Any",
            Self::Http => "HTTP",
            Self::Https => "HTTPS",
            Self::Unknown => "Unknown",
        }
    }

    /// The lower-case name stored in a project and in Burp's options JSON.
    pub fn key(self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::Http => "http",
            Self::Https => "https",
            Self::Unknown => "unknown",
        }
    }

    /// None for a name that is none of the three: reading it as `Any`
    /// would widen a rule from a hand-edited file.
    pub fn from_key(key: &str) -> Option<Self> {
        match key.to_ascii_lowercase().as_str() {
            "any" => Some(Self::Any),
            "http" => Some(Self::Http),
            "https" => Some(Self::Https),
            _ => None,
        }
    }
}

/// One rule of "Use advanced scope control" (Target > Scope): a protocol and
/// three expressions, all of which must match. An empty expression matches
/// anything.
///
/// Matching follows Burp build 51467 (`burp.Zx84.ZE`, `burp.Zw_3.Zq`):
/// - host: an IPv4 range when the text parses as one (`burp.Zchq`), else a
///   case-insensitive regex searched in the host;
/// - port: a case-insensitive regex searched in the decimal port;
/// - file: a case-insensitive regex searched in the path with its query
///   string. No IP range: only the host field is labelled "Host or IP range"
///   in Burp's UI (UI label basis, not confirmed against Burp; #737 H5).
///
/// Two deliberate differences. Burp resolves a host name to test it against
/// an IP range; here only a literal IPv4 host matches one, so looking at the
/// scope never waits on DNS. And an expression that is not a valid regex
/// matches nothing here (Burp falls back to matching everything), as for the
/// simple rules: a typo must not widen the scope. For an exclude rule of the
/// advanced list that means the invalid expression matches everything, so the
/// rule excludes on its other fields (#737 H2). The simple list keeps the
/// #246 ruling: an invalid exclude excludes nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdvancedScopeRule {
    pub enabled: bool,
    pub include: bool,
    pub protocol: ScopeProtocol,
    pub host: String,
    pub port: String,
    pub file: String,
}

impl AdvancedScopeRule {
    /// The rule Burp makes from a URL (`burp.Zwq.Zt`): that protocol, exactly
    /// that host and port, and every file under that path.
    pub fn from_url(url: &str, include: bool) -> Option<Self> {
        let parts = UrlParts::parse(url)?;
        let path = parts.file.split('?').next().unwrap_or_default();
        Some(Self {
            enabled: true,
            include,
            protocol: if parts.secure {
                ScopeProtocol::Https
            } else {
                ScopeProtocol::Http
            },
            host: format!("^{}$", regex::escape(&parts.host)),
            port: format!("^{}$", parts.port),
            file: format!("^{}.*", regex::escape(path)),
        })
    }
}

/// #953: the most a URL-list file may hold; a larger file is refused.
pub const URL_LIST_MAX_BYTES: u64 = 8 * 1024 * 1024;

/// What a URL-list import did: rules added, URLs whose rule was already
/// there (in any state), and lines that were not URLs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UrlListImport {
    pub added: usize,
    pub present: usize,
    pub bad: usize,
}

/// The rules of a URL list (Burp's Paste URL and Load): one URL per line,
/// blank lines and lines starting with `#` skipped, a leading byte-order
/// mark ignored. Returns the rules and the number of lines that were not
/// URLs.
pub fn parse_url_list(text: &str, include: bool) -> (Vec<AdvancedScopeRule>, usize) {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut out = Vec::new();
    let mut bad = 0;
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match AdvancedScopeRule::from_url(line, include) {
            Some(rule) => out.push(rule),
            None => bad += 1,
        }
    }
    (out, bad)
}

/// Read a URL-list file, refusing one past [`URL_LIST_MAX_BYTES`].
pub fn read_url_list(path: &std::path::Path) -> std::io::Result<String> {
    use std::io::Read;
    let file = std::fs::File::open(path)?;
    let mut text = String::new();
    file.take(URL_LIST_MAX_BYTES + 1)
        .read_to_string(&mut text)?;
    if text.len() as u64 > URL_LIST_MAX_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("larger than {} MiB", URL_LIST_MAX_BYTES / (1024 * 1024)),
        ));
    }
    Ok(text)
}

impl AdvancedScopeRule {
    /// The rule apart from Enabled: an imported URL whose rule is already
    /// there, enabled or not, is not added again.
    fn identity(&self) -> (bool, &'static str, &str, &str, &str) {
        (
            self.include,
            self.protocol.key(),
            &self.host,
            &self.port,
            &self.file,
        )
    }
}

/// What an advanced rule looks at in a URL.
#[derive(Clone, Debug, PartialEq, Eq)]
struct UrlParts {
    secure: bool,
    host: String,
    port: u16,
    /// Path and query string; "/" when the URL has none.
    file: String,
}

impl UrlParts {
    fn parse(url: &str) -> Option<Self> {
        Self::read(url).map(|(parts, ..)| parts)
    }

    /// The URL's parts, whether it names its port, and whether anything (a
    /// "/" at least) follows the host and port.
    fn read(url: &str) -> Option<(Self, bool, bool)> {
        let (scheme, rest) = url.trim().split_once("://")?;
        let secure = match scheme.to_ascii_lowercase().as_str() {
            "http" | "ws" => false,
            "https" | "wss" => true,
            _ => return None,
        };
        let rest = rest.split('#').next().unwrap_or_default();
        let cut = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, file) = rest.split_at(cut);
        let authority = authority.rsplit('@').next().unwrap_or_default();
        let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
            let (host, after) = v6.split_once(']')?;
            (host, after.strip_prefix(':'))
        } else {
            match authority.rsplit_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (authority, None),
            }
        };
        if host.is_empty() {
            return None;
        }
        let named = port.is_some_and(|p| !p.is_empty());
        let port = match port {
            Some(p) if !p.is_empty() => p.parse().ok()?,
            _ if secure => 443,
            _ => 80,
        };
        let followed = !file.is_empty();
        let file = match file {
            "" => "/".to_string(),
            f if f.starts_with('?') => format!("/{f}"),
            f => f.to_string(),
        };
        let parts = Self {
            secure,
            host: host.to_string(),
            port,
            file,
        };
        Some((parts, named, followed))
    }

    /// The parts of a recorded exchange. Port 0 is one that was not recorded.
    fn recorded(https: bool, host: &str, port: u16, path: &str) -> Self {
        Self {
            secure: https,
            host: bare_host(host, port).to_string(),
            port: match port {
                0 => default_port(https),
                port => port,
            },
            file: if path.is_empty() {
                "/".into()
            } else {
                path.to_string()
            },
        }
    }

    /// `scheme://host`, with the port when `port` asks for it.
    fn origin(&self, port: bool) -> String {
        let scheme = if self.secure { "https" } else { "http" };
        let (open, close) = if self.host.contains(':') {
            ("[", "]")
        } else {
            ("", "")
        };
        let host = &self.host;
        if port {
            format!("{scheme}://{open}{host}{close}:{}", self.port)
        } else {
            format!("{scheme}://{open}{host}{close}")
        }
    }
}

fn default_port(https: bool) -> u16 {
    if https { 443 } else { 80 }
}

/// `host` without a trailing `:port` (a recorded host may carry one).
fn host_without_port(host: &str, port: u16) -> &str {
    host.strip_suffix(&format!(":{port}")).unwrap_or(host)
}

/// [`host_without_port`] without the brackets a recorded IPv6 host may carry
/// (`[::1]`): rules and parsed URLs hold the bare address.
fn bare_host(host: &str, port: u16) -> &str {
    let host = host_without_port(host, port);
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
}

/// An IPv4 range in Burp's syntax (`burp.Zchq.Zv`): four octets, each `N` or
/// `N-M` with M above N, and an optional `/prefix` after the fourth. With a
/// prefix, the octet the prefix ends in is widened to its block and the
/// octets after it are 0-255. Returns the low and high bound of each octet.
fn parse_ip_range(text: &str) -> Option<[(u32, u32); 4]> {
    fn number(b: &[u8], from: usize) -> Option<(u32, usize)> {
        let end = from + b[from..].iter().take_while(|c| c.is_ascii_digit()).count();
        let n = std::str::from_utf8(&b[from..end])
            .ok()?
            .parse::<u32>()
            .ok()?;
        (n <= 255).then_some((n, end))
    }
    let b = text.as_bytes();
    let mut range = [(0u32, 0u32); 4];
    let (mut pos, mut octet) = (0usize, 0usize);
    while pos < b.len() {
        if octet > 3 {
            return None;
        }
        let (low, after) = number(b, pos)?;
        pos = after;
        let mut high = low;
        if b.get(pos) == Some(&b'-') {
            let (h, after) = number(b, pos + 1)?;
            if h <= low {
                return None;
            }
            (high, pos) = (h, after);
        }
        range[octet] = (low, high);
        if octet == 3 && b.get(pos) == Some(&b'/') {
            let digits = &text[pos + 1..];
            if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
                return None;
            }
            let prefix = digits.parse::<usize>().ok().filter(|p| *p <= 32)?;
            let whole = prefix / 8;
            if whole < 4 {
                let block = 1u32 << (8 - prefix % 8);
                range[whole] = (
                    block * (range[whole].0 / block),
                    block * (1 + range[whole].1 / block) - 1,
                );
                for later in &mut range[whole + 1..] {
                    *later = (0, 255);
                }
            }
            return Some(range);
        }
        // The fourth octet ends the text; the others end in a dot with more
        // to follow.
        let ended = pos == b.len();
        if (octet == 3) != ended || (!ended && (b[pos] != b'.' || pos + 1 == b.len())) {
            return None;
        }
        pos += 1;
        octet += 1;
    }
    Some(range)
}

/// One expression of an advanced rule, compiled.
#[derive(Clone)]
enum FieldMatcher {
    Any,
    Ip([(u32, u32); 4]),
    Regex(regex::Regex),
    /// An invalid regex: in an include rule it matches nothing, in an
    /// exclude rule everything, so a typo never widens the scope (see
    /// [`AdvancedScopeRule`]). The flag is that answer.
    Invalid(bool),
}

impl FieldMatcher {
    fn new(text: &str, ip_range: bool, include: bool) -> Self {
        if text.is_empty() {
            return Self::Any;
        }
        if ip_range && let Some(range) = parse_ip_range(text) {
            return Self::Ip(range);
        }
        regex::RegexBuilder::new(text)
            .case_insensitive(true)
            .build()
            .map_or(Self::Invalid(!include), Self::Regex)
    }

    fn is_match(&self, text: &str) -> bool {
        match self {
            Self::Any => true,
            Self::Ip(range) => text.parse::<std::net::Ipv4Addr>().is_ok_and(|ip| {
                ip.octets()
                    .iter()
                    .zip(range)
                    .all(|(o, (low, high))| (*low..=*high).contains(&u32::from(*o)))
            }),
            Self::Regex(re) => re.is_match(text),
            Self::Invalid(matches) => *matches,
        }
    }
}

/// An enabled advanced include that no URL can match: an Unknown protocol, or
/// a field that is the never-matching marker or an invalid regular expression
/// (which, in an include, matches nothing).
fn advanced_include_matches_nothing(
    rule: &AdvancedScopeRule,
    compiled: &CompiledAdvancedRule,
) -> bool {
    rule.protocol == ScopeProtocol::Unknown
        || [
            (&rule.host, &compiled.host),
            (&rule.port, &compiled.port),
            (&rule.file, &compiled.file),
        ]
        .iter()
        .any(|(text, matcher)| {
            text.as_str() == NEVER_MATCHING || matches!(matcher, FieldMatcher::Invalid(false))
        })
}

/// An enabled, non-blank simple include that no URL can match: the marker or
/// an invalid regular expression (compiled to [`PatternMatcher::Never`]). A
/// blank pattern is not this: it is never compiled, so it neither admits nor
/// excludes anything.
fn simple_include_matches_nothing(rule: &ScopeRule, compiled: &CompiledScopeRule) -> bool {
    matches!(compiled.matcher, PatternMatcher::Never)
        || (rule.is_regex && rule.pattern == NEVER_MATCHING)
}

#[derive(Clone)]
struct CompiledAdvancedRule {
    include: bool,
    protocol: ScopeProtocol,
    host: FieldMatcher,
    port: FieldMatcher,
    file: FieldMatcher,
}

impl CompiledAdvancedRule {
    fn new(rule: &AdvancedScopeRule) -> Self {
        Self {
            include: rule.include,
            protocol: rule.protocol,
            host: FieldMatcher::new(&rule.host, true, rule.include),
            port: FieldMatcher::new(&rule.port, false, rule.include),
            // Only the host takes an IP range (Burp's "Host or IP range").
            file: FieldMatcher::new(&rule.file, false, rule.include),
        }
    }

    fn is_match(&self, url: &UrlParts) -> bool {
        let protocol = match self.protocol {
            ScopeProtocol::Any => true,
            ScopeProtocol::Http => !url.secure,
            ScopeProtocol::Https => url.secure,
            ScopeProtocol::Unknown => !self.include,
        };
        protocol
            && self.host.is_match(&url.host)
            && self.port.is_match(&url.port.to_string())
            && self.file.is_match(&url.file)
    }
}

/// Which cookies or parameters, by name, a session rule updates: every one
/// but those named, or only those.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct NameFilter {
    pub only: bool,
    pub names: Vec<String>,
}

impl NameFilter {
    /// The filter that admits nothing.
    pub fn none() -> Self {
        Self {
            only: true,
            names: Vec::new(),
        }
    }

    pub fn admits(&self, name: &str) -> bool {
        self.names.iter().any(|n| n == name) == self.only
    }
}

/// The URLs a session rule applies to (Burp's "URL scope").
#[derive(Clone, Default)]
pub enum UrlScope {
    #[default]
    All,
    Target,
    Own(ScopeRules),
}

/// One session-handling rule. The local implementation supports the original's
/// core actions: set a header, reuse a captured cookie, or run a macro first.
#[derive(Clone)]
pub struct SessionRule {
    pub enabled: bool,
    pub name: String,
    /// One of [`SESSION_ACTIONS`].
    pub action: String,
    pub host_match: String,
    /// The action's argument: `Name: value`, `name=value`, a cookie name, a
    /// macro name, or an extension's session handling action.
    pub value: String,
    /// Tools the rule applies to (Burp's "Tools scope").
    pub tools: Vec<String>,
    /// "check session": the expression looked for in the validation response.
    pub check: String,
    /// "check session": true when finding the expression means the session
    /// is invalid ("Please log in"), false when it means valid.
    pub check_invalid_on_match: bool,
    /// Beside `host_match`, which narrows it further.
    pub urls: UrlScope,
    /// Only requests with one of these parameters; empty for any request.
    pub named_params: Vec<String>,
    /// The cookies taken from the jar ("use cookie jar" and after a macro).
    pub cookies: NameFilter,
    /// The request's parameters that are given the value of the same name in
    /// the macro's last response.
    pub params: NameFilter,
}

/// Burp's default tool scope for a new session rule: everything except the
/// Proxy (which Burp marks "use with caution").
pub const SESSION_DEFAULT_TOOLS: [&str; 5] =
    ["Target", "Scanner", "Repeater", "Intruder", "Sequencer"];

/// The name Burp gives a duplicated session rule or macro: " - copy" is
/// appended unless the name already ends with it (burp.Zu1v rules,
/// burp.Zub7 macros).
pub fn duplicate_name(name: &str) -> String {
    if name.ends_with(" - copy") {
        name.to_string()
    } else {
        format!("{name} - copy")
    }
}

impl SessionRule {
    pub fn new() -> Self {
        Self {
            enabled: true,
            name: "New session rule".into(),
            action: "set header".into(),
            host_match: String::new(),
            value: String::new(),
            tools: SESSION_DEFAULT_TOOLS
                .iter()
                .map(|t| t.to_string())
                .collect(),
            check: String::new(),
            check_invalid_on_match: true,
            urls: UrlScope::All,
            named_params: Vec::new(),
            cookies: NameFilter::default(),
            params: NameFilter::default(),
        }
    }
}

impl Default for SessionRule {
    fn default() -> Self {
        Self::new()
    }
}

/// A reusable raw request executed by session rules and from the Sessions tab.
#[derive(Clone)]
pub struct Macro {
    pub name: String,
    pub request: String,
}

/// The scope list with its patterns compiled once, when the list is edited.
///
/// Readers take an `Arc` clone (`Shared.scope`) and match without holding the
/// lock; nothing recompiles a regex per URL.
#[derive(Clone, Default)]
pub struct ScopeRules {
    rules: Vec<ScopeRule>,
    compiled: Vec<CompiledScopeRule>,
    /// "Use advanced scope control": the advanced rules decide, the simple
    /// ones are kept but not consulted (Burp keeps the two lists apart too).
    advanced_mode: bool,
    advanced: Vec<AdvancedScopeRule>,
    advanced_compiled: Vec<CompiledAdvancedRule>,
}

#[derive(Clone)]
struct CompiledScopeRule {
    include: bool,
    matcher: PatternMatcher,
}

#[derive(Clone)]
enum PatternMatcher {
    Literal(String),
    Regex(regex::Regex),
    /// An invalid regex: the rule stays in the set and matches nothing, so
    /// an invalid include does not turn into "no includes, all in scope".
    Never,
    /// A literal that is a whole URL, or a prefix from Burp's simple list.
    Url(UrlRule),
}

/// Burp's URL prefix (golden montoya-scope): scheme and host (any case) must be
/// equal, and the path and query must start with the prefix's, ignoring case.
#[derive(Clone)]
struct UrlRule {
    /// None: the prefix names no protocol and is for both.
    secure: Option<bool>,
    /// In lower case.
    host: String,
    subdomains: bool,
    /// None: every port.
    port: Option<u16>,
    /// The rule says the port itself; else it is the scheme's default.
    names_port: bool,
    /// In lower case.
    file: String,
}

impl UrlRule {
    /// A prefix with no port is for the scheme's default port, as in Burp. It is
    /// for every port
    /// - when it excludes: rather a page too many than one too few,
    /// - when it has no protocol to tell the port,
    /// - when it is no more than `scheme://host` typed here: older versions
    ///   added that for a site on any port.
    fn new(prefix: &str, subdomains: bool, rule: &ScopeRule) -> Option<Self> {
        let scheme = prefix.contains("://");
        let (parts, names_port, followed) = if scheme {
            UrlParts::read(prefix)?
        } else {
            UrlParts::read(&format!("http://{prefix}"))?
        };
        let every_port = !rule.include || !scheme || !(followed || rule.is_regex);
        Some(Self {
            secure: scheme.then_some(parts.secure),
            host: parts.host.to_ascii_lowercase(),
            subdomains,
            port: (names_port || !every_port).then_some(parts.port),
            names_port,
            file: parts.file.to_ascii_lowercase(),
        })
    }

    fn is_match(&self, url: &UrlParts, port_known: bool) -> bool {
        let host = url.host.as_bytes();
        let same_host = match host.len().checked_sub(self.host.len()) {
            Some(before) => {
                host[before..].eq_ignore_ascii_case(self.host.as_bytes())
                    && (before == 0 || self.subdomains && host[before - 1] == b'.')
            }
            None => false,
        };
        let start = url.file.as_bytes().get(..self.file.len());
        same_host
            && self.secure.is_none_or(|secure| secure == url.secure)
            && (!port_known || self.port.is_none_or(|port| port == url.port))
            && start.is_some_and(|start| start.eq_ignore_ascii_case(self.file.as_bytes()))
    }
}

/// A URL as the simple rules look at it.
struct Subject<'a> {
    text: std::borrow::Cow<'a, str>,
    /// The URL without its port: text and regular expressions are mostly
    /// written without one, and match with either.
    bare: Option<String>,
    parts: Option<UrlParts>,
    port_known: bool,
}

impl<'a> Subject<'a> {
    fn of_url(url: &'a str) -> Self {
        let read = UrlParts::read(url);
        let bare = (read.as_ref())
            .filter(|(_, named, _)| *named)
            .map(|(parts, ..)| parts.origin(false) + &parts.file);
        Self {
            text: url.into(),
            bare,
            parts: read.map(|(parts, ..)| parts),
            port_known: true,
        }
    }

    fn recorded(parts: UrlParts, port_known: bool) -> Self {
        let bare = parts.origin(false) + &parts.file;
        let named = port_known && parts.port != default_port(parts.secure);
        let (text, bare) = if named {
            (parts.origin(true) + &parts.file, Some(bare))
        } else {
            (bare, None)
        };
        Self {
            text: text.into(),
            bare,
            parts: Some(parts),
            port_known,
        }
    }
}

impl PatternMatcher {
    fn new(rule: &ScopeRule) -> Self {
        let prefix = if rule.is_regex {
            crate::burp_config::burp_prefix_of(rule)
        } else {
            (rule.pattern.contains("://")).then(|| (rule.pattern.clone(), false))
        };
        if let Some((prefix, subdomains)) = prefix
            && let Some(url) = UrlRule::new(&prefix, subdomains, rule)
        {
            return Self::Url(url);
        }
        if rule.is_regex {
            regex::Regex::new(&rule.pattern).map_or(Self::Never, Self::Regex)
        } else {
            Self::Literal(rule.pattern.clone())
        }
    }

    fn is_match(&self, url: &Subject) -> bool {
        let either =
            |hit: &dyn Fn(&str) -> bool| hit(&url.text) || url.bare.as_deref().is_some_and(hit);
        match self {
            Self::Literal(needle) => either(&|text| text.contains(needle.as_str())),
            Self::Regex(re) => either(&|text| re.is_match(text)),
            Self::Url(rule) => {
                (url.parts.as_ref()).is_some_and(|p| rule.is_match(p, url.port_known))
            }
            Self::Never => false,
        }
    }
}

impl ScopeRules {
    /// Compile every enabled, non-blank rule; the rest select nothing.
    pub fn new(rules: Vec<ScopeRule>) -> Self {
        let compiled = rules
            .iter()
            .filter(|r| r.enabled && !r.pattern.trim().is_empty())
            .map(|r| CompiledScopeRule {
                include: r.include,
                matcher: PatternMatcher::new(r),
            })
            .collect();
        Self {
            rules,
            compiled,
            ..Self::default()
        }
    }

    /// The whole scope: the simple rules, the advanced rules and which of
    /// the two lists decides.
    pub fn with_advanced(
        rules: Vec<ScopeRule>,
        advanced: Vec<AdvancedScopeRule>,
        advanced_mode: bool,
    ) -> Self {
        let mut scope = Self::new(rules);
        scope.advanced_compiled = Self::compile_advanced(&advanced);
        scope.advanced = advanced;
        scope.advanced_mode = advanced_mode;
        scope
    }

    fn compile_advanced(rules: &[AdvancedScopeRule]) -> Vec<CompiledAdvancedRule> {
        rules
            .iter()
            .filter(|r| r.enabled)
            .map(CompiledAdvancedRule::new)
            .collect()
    }

    pub fn advanced_mode(&self) -> bool {
        self.advanced_mode
    }

    pub fn advanced_rules(&self) -> &[AdvancedScopeRule] {
        &self.advanced
    }

    /// #953: add the rules of a URL list to the advanced list. A URL whose
    /// rule is already there (enabled or not) is counted, not added again,
    /// so a disabled rule stays disabled. The mode is unchanged.
    pub fn import_url_list(&mut self, text: &str, include: bool) -> UrlListImport {
        let (found, bad) = parse_url_list(text, include);
        let mut advanced = self.advanced.clone();
        let mut seen: std::collections::HashSet<(bool, &'static str, String, String, String)> =
            self.advanced
                .iter()
                .map(|r| {
                    let (i, p, h, po, f) = r.identity();
                    (i, p, h.to_string(), po.to_string(), f.to_string())
                })
                .collect();
        let mut out = UrlListImport {
            bad,
            ..Default::default()
        };
        for rule in found {
            let (i, p, h, po, f) = rule.identity();
            if seen.insert((i, p, h.to_string(), po.to_string(), f.to_string())) {
                advanced.push(rule);
                out.added += 1;
            } else {
                out.present += 1;
            }
        }
        if out.added > 0 {
            *self = Self::with_advanced(self.rules.clone(), advanced, self.advanced_mode);
        }
        out
    }

    pub fn push_advanced(&mut self, rule: AdvancedScopeRule) {
        if rule.enabled {
            self.advanced_compiled
                .push(CompiledAdvancedRule::new(&rule));
        }
        self.advanced.push(rule);
    }

    /// Add a URL to the list that decides (include or exclude). In advanced
    /// mode the rule is the one Burp makes from a URL
    /// ([`AdvancedScopeRule::from_url`]); a URL that cannot be read as one
    /// adds nothing there and false is returned.
    pub fn add_url(&mut self, url: &str, include: bool) -> bool {
        if self.advanced_mode {
            let Some(rule) = AdvancedScopeRule::from_url(url, include) else {
                return false;
            };
            if !self.advanced.contains(&rule) {
                self.push_advanced(rule);
            }
            return true;
        }
        let mut rule = ScopeRule::include(url, false);
        rule.include = include;
        // As Burp: a URL without a port is on its scheme's default port.
        if UrlParts::read(url).is_some_and(|(_, _, followed)| !followed) {
            rule.pattern = format!("{}/", url.trim());
        }
        self.push(rule);
        true
    }

    /// Whether the scope narrows what is shown as in scope. Advanced mode
    /// always narrows: an advanced scope with no enabled include rule holds
    /// nothing (#853). Simple mode narrows only once an enabled include
    /// rule exists; with none, everything is in scope (the Burp default).
    pub fn narrows(&self) -> bool {
        self.advanced_mode || self.has_includes()
    }

    /// The site-map tree's depth-0 shading: a host shows in scope unless
    /// the scope narrows and leaves it out (#853 tree shading).
    pub fn tree_host_in_scope(&self, url: &str) -> bool {
        self.in_scope_or_unscoped(url)
    }

    /// "All traffic until a scope is set": true for every URL while the
    /// scope does not narrow (simple mode with no enabled include rule),
    /// else [`in_scope`](Self::in_scope). For WebProbe's own defaults that
    /// predate the Burp rule (#909); a Burp scope test uses `in_scope`.
    pub fn in_scope_or_unscoped(&self, url: &str) -> bool {
        !self.narrows() || self.in_scope(url)
    }

    /// Whether a tool that works on its own (a crawl, recon, an agent's call) may
    /// send to `url`: no exclude rule matches it and, once there is an include
    /// rule, one does. An exclude-only scope leaves everything else open.
    pub fn permits(&self, url: &str) -> bool {
        !self.excludes(url) && (!self.has_includes() || self.in_scope(url))
    }

    /// [`permits`](Self::permits) for a request about to go to this service.
    pub fn permits_exchange(&self, https: bool, host: &str, port: u16, path: &str) -> bool {
        let parts = UrlParts::recorded(https, host, port, path);
        let excluded = if self.advanced_mode {
            (self.advanced_compiled.iter()).any(|r| !r.include && r.is_match(&parts))
        } else {
            let url = Subject::recorded(parts, true);
            (self.compiled.iter()).any(|r| !r.include && r.matcher.is_match(&url))
        };
        !excluded && (!self.has_includes() || self.in_scope_exchange(https, host, port, path))
    }

    /// An enabled exclude rule exists in the list that decides.
    pub fn has_excludes(&self) -> bool {
        if self.advanced_mode {
            self.advanced_compiled.iter().any(|r| !r.include)
        } else {
            self.compiled.iter().any(|r| !r.include)
        }
    }

    /// The simple scope list, for the API/MCP/CLI surfaces.
    pub fn entries(&self) -> &[ScopeRule] {
        &self.rules
    }

    /// An enabled include rule exists in the list that decides.
    pub fn has_includes(&self) -> bool {
        if self.advanced_mode {
            self.advanced.iter().any(|r| r.enabled && r.include)
        } else {
            self.rules
                .iter()
                .any(|r| r.enabled && r.include && !r.pattern.trim().is_empty())
        }
    }

    /// An enabled exclude rule matches `url`. Unlike "not in scope", false
    /// for a URL no rule mentions.
    pub fn excludes(&self, url: &str) -> bool {
        if self.advanced_mode {
            let parts = UrlParts::parse(url);
            return parts.is_some_and(|p| {
                self.advanced_compiled
                    .iter()
                    .any(|r| !r.include && r.is_match(&p))
            });
        }
        let url = Subject::of_url(url);
        (self.compiled.iter()).any(|r| !r.include && r.matcher.is_match(&url))
    }

    /// Nothing can be in scope: advanced mode with no enabled include, or a
    /// scope whose enabled includes all match nothing (#751 J2, #1064): the
    /// [`NEVER_MATCHING`] marker in any field, an invalid regular expression
    /// (an include with one matches nothing), or an Unknown protocol. A simple
    /// scope with no include at all holds nothing too (#909, as in Burp), and a
    /// blank include is no include (it is never compiled, as in
    /// [`ScopeRules::in_scope`]). The in-scope history uses this to
    /// explain an empty table (#915).
    pub fn admits_nothing(&self) -> bool {
        // Read from the matchers compiled when the list was edited, so a
        // frame that asks does not compile anything: `compiled` and
        // `advanced_compiled` hold one entry per enabled (non-blank) rule,
        // in list order.
        if self.advanced_mode {
            !self
                .advanced
                .iter()
                .filter(|r| r.enabled)
                .zip(&self.advanced_compiled)
                .any(|(r, c)| r.include && !advanced_include_matches_nothing(r, c))
        } else {
            !self
                .rules
                .iter()
                .filter(|r| r.enabled && !r.pattern.trim().is_empty())
                .zip(&self.compiled)
                .any(|(r, c)| c.include && !simple_include_matches_nothing(r, c))
        }
    }

    /// Enabled rules in the list that decides.
    pub fn enabled_count(&self) -> usize {
        if self.advanced_mode {
            self.advanced.iter().filter(|r| r.enabled).count()
        } else {
            self.rules.iter().filter(|r| r.enabled).count()
        }
    }

    pub fn rules(&self) -> &[ScopeRule] {
        &self.rules
    }

    pub fn into_rules(self) -> Vec<ScopeRule> {
        self.rules
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn push(&mut self, rule: ScopeRule) {
        if rule.enabled && !rule.pattern.trim().is_empty() {
            self.compiled.push(CompiledScopeRule {
                include: rule.include,
                matcher: PatternMatcher::new(&rule),
            });
        }
        self.rules.push(rule);
    }

    pub fn retain(&mut self, mut keep: impl FnMut(&ScopeRule) -> bool) {
        let rules = std::mem::take(&mut self.rules);
        let advanced = std::mem::take(&mut self.advanced);
        *self = Self::with_advanced(
            rules.into_iter().filter(|r| keep(r)).collect(),
            advanced,
            self.advanced_mode,
        );
    }

    /// Advanced mode, as Burp's own scope test: an enabled include rule
    /// must match and no enabled exclude rule may. With no enabled include
    /// rule nothing is in scope (#853); an exclude never widens scope.
    fn advanced_decides(&self, parts: Option<&UrlParts>) -> bool {
        let hit = |r: &CompiledAdvancedRule| parts.is_some_and(|p| r.is_match(p));
        if self.advanced_compiled.iter().any(|r| !r.include && hit(r)) {
            return false;
        }
        self.advanced_compiled.iter().filter(|r| r.include).any(hit)
    }

    /// [`in_scope`](Self::in_scope) for a recorded exchange.
    pub fn in_scope_exchange(&self, https: bool, host: &str, port: u16, path: &str) -> bool {
        let parts = UrlParts::recorded(https, host, port, path);
        if self.advanced_mode {
            return self.advanced_decides(Some(&parts));
        }
        self.simple_decides(&Subject::recorded(parts, true))
    }

    /// [`in_scope`](Self::in_scope) for something recorded with its host only (an
    /// issue): in scope when the host is, over either protocol and, in simple
    /// mode, on any port.
    pub fn in_scope_host(&self, host: &str, path: &str) -> bool {
        let host = match host.parse::<std::net::Ipv6Addr>() {
            Ok(address) => format!("[{address}]"),
            Err(_) => host.to_string(),
        };
        ["http", "https"].into_iter().any(|scheme| {
            let Some((parts, named, _)) = UrlParts::read(&format!("{scheme}://{host}{path}"))
            else {
                return false;
            };
            if self.advanced_mode {
                self.advanced_decides(Some(&parts))
            } else {
                self.simple_decides(&Subject::recorded(parts, named))
            }
        })
    }

    /// [`in_scope`](Self::in_scope) for a WebSocket connection: `service` is its
    /// TLS flag and port, None in projects that did not record them.
    pub fn in_scope_socket(&self, host: &str, service: Option<(bool, u16)>) -> bool {
        match service {
            Some((tls, port)) => self.in_scope_exchange(tls, host, port, "/"),
            None => self.in_scope_host(host, "/"),
        }
    }

    /// The one-shot transport's port checkpoint (F-22, the CEO ruling on
    /// the #1345 review's finding 1): on a non-default port only an include
    /// rule that explicitly names the port satisfies the scope - a rule with
    /// no port matches nothing here, even one that is for every port. Default
    /// ports (80/443 as the scheme implies) are covered by the exchange check
    /// alone. Scope is a safety boundary and fails closed.
    pub fn include_names_port(&self, https: bool, host: &str, port: u16, path: &str) -> bool {
        if port == default_port(https) {
            return true;
        }
        let parts = UrlParts::recorded(https, host, port, path);
        if !self.advanced_mode {
            return self.compiled.iter().any(|r| {
                r.include
                    && matches!(&r.matcher, PatternMatcher::Url(rule)
                        if rule.names_port && rule.is_match(&parts, true))
            });
        }
        self.advanced
            .iter()
            .filter(|r| r.enabled)
            .zip(&self.advanced_compiled)
            .any(|(r, c)| r.include && !r.port.trim().is_empty() && c.is_match(&parts))
    }

    /// Burp's own scope test (burp.Zex.ZU): an include rule must match and
    /// no exclude rule may, so an empty scope holds nothing. One look at one
    /// state of the scope.
    pub fn burp_in_scope(&self, url: &str) -> bool {
        self.has_includes() && self.in_scope(url)
    }

    /// "Add to scope" for a recorded exchange's host: the rule for that protocol,
    /// host and port, in the list that decides. One that is already there is not
    /// added again.
    pub fn add_origin(&mut self, https: bool, host: &str, port: u16) {
        let parts = UrlParts::recorded(https, host, port, "/");
        if self.advanced_mode {
            self.add_url(&format!("{}/", parts.origin(true)), true);
            return;
        }
        let bare = parts.origin(false);
        let rule = if parts.port == default_port(https) {
            format!("{bare}/")
        } else {
            format!("{}/", parts.origin(true))
        };
        // Older versions added the host without its port, for all of them.
        if !(self.rules.iter()).any(|r| r.include && (r.pattern == rule || r.pattern == bare)) {
            self.push(ScopeRule::include(rule, false));
        }
    }

    /// Text that changes whenever the scope does: a cache that depends on
    /// the scope keys on it. Every component is length-prefixed, so a `|` or
    /// a rule boundary inside a pattern cannot make two different scopes
    /// share a key (#911).
    pub fn cache_key(&self) -> String {
        fn push(key: &mut String, part: &str) {
            key.push_str(&part.len().to_string());
            key.push(':');
            key.push_str(part);
        }
        let mut key = String::new();
        push(&mut key, if self.advanced_mode { "1" } else { "0" });
        push(&mut key, &self.rules.len().to_string());
        for r in &self.rules {
            push(&mut key, if r.enabled { "1" } else { "0" });
            push(&mut key, if r.include { "1" } else { "0" });
            push(&mut key, if r.is_regex { "1" } else { "0" });
            push(&mut key, &r.pattern);
        }
        push(&mut key, &self.advanced.len().to_string());
        for r in &self.advanced {
            push(&mut key, if r.enabled { "1" } else { "0" });
            push(&mut key, if r.include { "1" } else { "0" });
            push(&mut key, r.protocol.key());
            push(&mut key, &r.host);
            push(&mut key, &r.port);
            push(&mut key, &r.file);
        }
        key
    }

    /// True when the URL is in target scope: an enabled include rule must
    /// match and no exclude rule may, in either mode, so a scope with no
    /// include rule holds nothing, as in Burp (#853 advanced, #909 simple).
    /// A caller that means "all traffic until a scope is set" says so with
    /// [`in_scope_or_unscoped`](Self::in_scope_or_unscoped).
    pub fn in_scope(&self, url: &str) -> bool {
        if self.advanced_mode {
            // A URL that cannot be read has no protocol, host or port to
            // match: no rule selects it.
            return self.advanced_decides(UrlParts::parse(url).as_ref());
        }
        self.simple_decides(&Subject::of_url(url))
    }

    /// Simple mode: an include rule must match and no exclude rule may. A blank
    /// rule is not compiled: it is the one the editor adds before a pattern is
    /// typed, and selects nothing (#246).
    fn simple_decides(&self, url: &Subject) -> bool {
        let hit = |include: bool| {
            (self.compiled.iter()).any(|r| r.include == include && r.matcher.is_match(url))
        };
        !hit(false) && hit(true)
    }
}

impl std::ops::Deref for ScopeRules {
    type Target = [ScopeRule];

    fn deref(&self) -> &Self::Target {
        &self.rules
    }
}

impl From<Vec<ScopeRule>> for ScopeRules {
    fn from(rules: Vec<ScopeRule>) -> Self {
        Self::new(rules)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn duplicates_are_named_as_burp_names_them() {
        assert_eq!(super::duplicate_name("Login"), "Login - copy");
        assert_eq!(super::duplicate_name("Login - copy"), "Login - copy");
    }

    use super::*;

    #[test]
    fn excludes_names_only_what_an_exclude_rule_matches() {
        let exclude = |pattern: &str, is_regex| ScopeRule {
            include: false,
            ..ScopeRule::include(pattern, is_regex)
        };
        let simple = ScopeRules::new(vec![
            ScopeRule::include("http://a.test/", false),
            exclude("http://a.test/admin", false),
            exclude("delete$", true),
        ]);
        assert!(simple.excludes("http://a.test/admin/x"));
        assert!(simple.excludes("http://a.test:8080/admin/x"));
        assert!(simple.excludes("http://b.test/item/delete"));
        assert!(!simple.excludes("http://a.test/"));
        assert!(!simple.excludes("http://b.test/"), "merely not in scope");
        let advanced = ScopeRules::with_advanced(
            vec![exclude("http://c.test/", false)],
            vec![AdvancedScopeRule::from_url("http://a.test:8080/admin", false).unwrap()],
            true,
        );
        assert!(advanced.excludes("http://a.test:8080/admin/x"));
        assert!(!advanced.excludes("http://a.test:8080/"));
        assert!(
            !advanced.excludes("http://c.test/"),
            "the other list decides"
        );
    }

    /// A tool that works on its own: an exclude-only scope leaves the rest open,
    /// in either mode.
    #[test]
    fn permits_is_open_until_there_is_an_include() {
        for advanced in [false, true] {
            let mut scope = ScopeRules::with_advanced(vec![], vec![], advanced);
            assert!(!scope.has_excludes() && scope.permits("http://a.test/x"));
            scope.add_url("http://a.test/admin", false);
            assert!(scope.has_excludes() && scope.permits("http://b.test/"));
            assert!(scope.permits("http://a.test/x") && !scope.permits("http://a.test/admin/x"));
            assert!(!scope.permits_exchange(false, "a.test", 80, "/admin/x"));
            scope.add_url("http://a.test/", true);
            assert!(scope.permits("http://a.test/x") && !scope.permits("http://b.test/"));
            assert!(scope.permits_exchange(false, "a.test", 80, "/x"));
            assert!(!scope.permits_exchange(false, "a.test", 81, "/x"));
        }
    }

    #[test]
    fn compiled_scope_keeps_the_include_exclude_semantics() {
        let rules = ScopeRules::new(vec![
            ScopeRule::include("example\\.com", true),
            ScopeRule {
                enabled: true,
                include: false,
                pattern: "/logout".into(),
                is_regex: false,
            },
            ScopeRule {
                enabled: false,
                include: true,
                pattern: "never".into(),
                is_regex: false,
            },
            ScopeRule {
                enabled: true,
                include: true,
                pattern: "   ".into(),
                is_regex: true,
            },
        ]);
        assert!(rules.in_scope("https://example.com/a"));
        assert!(!rules.in_scope("https://example.com/logout"));
        assert!(!rules.in_scope("https://other.test/a"));
        assert!(!ScopeRules::default().in_scope("anything"), "#909");
    }

    fn advanced(
        include: bool,
        protocol: ScopeProtocol,
        host: &str,
        port: &str,
        file: &str,
    ) -> AdvancedScopeRule {
        AdvancedScopeRule {
            enabled: true,
            include,
            protocol,
            host: host.into(),
            port: port.into(),
            file: file.into(),
        }
    }

    /// Burp's IPv4 range syntax (burp.Zchq.Zv, build 51467).
    #[test]
    fn ip_ranges_parse_as_burp_does() {
        let full = (0, 255);
        assert_eq!(
            parse_ip_range("10.1.2.3"),
            Some([(10, 10), (1, 1), (2, 2), (3, 3)])
        );
        assert_eq!(
            parse_ip_range("10.1.2-20.3"),
            Some([(10, 10), (1, 1), (2, 20), (3, 3)])
        );
        assert_eq!(
            parse_ip_range("10.1.2.3/32"),
            Some([(10, 10), (1, 1), (2, 2), (3, 3)])
        );
        assert_eq!(
            parse_ip_range("10.1.2.3/24"),
            Some([(10, 10), (1, 1), (2, 2), full])
        );
        assert_eq!(
            parse_ip_range("10.1.2.77/26"),
            Some([(10, 10), (1, 1), (2, 2), (64, 127)])
        );
        assert_eq!(
            parse_ip_range("172.16.5.9/12"),
            Some([(172, 172), (16, 31), full, full])
        );
        assert_eq!(parse_ip_range("1.2.3.4/0"), Some([full, full, full, full]));
        for bad in [
            "10.1.2",
            "10.1.2.",
            "10.1.2.3.4",
            "10.1.2.256",
            "10.1.2.5-5",
            "10.1.2.9-3",
            "10.1.2.3/33",
            "10.1.2.3/",
            "10.1.2.3/x",
            "10.1.2.3 ",
            "a.b.c.d",
            "10..2.3",
            "example.com",
            "^10\\.1\\.2\\.3$",
            "10.1.2/24",
        ] {
            assert_eq!(parse_ip_range(bad), None, "{bad}");
        }
    }

    #[test]
    fn urls_split_into_protocol_host_port_and_file() {
        let p = UrlParts::parse("https://User@Example.com/a/b?x=1#frag").unwrap();
        assert_eq!(
            (p.secure, p.host.as_str(), p.port, p.file.as_str()),
            (true, "Example.com", 443, "/a/b?x=1")
        );
        let p = UrlParts::parse("http://10.0.0.5:8080").unwrap();
        assert_eq!(
            (p.secure, p.host.as_str(), p.port, p.file.as_str()),
            (false, "10.0.0.5", 8080, "/")
        );
        let p = UrlParts::parse("wss://[::1]:9443?x").unwrap();
        assert_eq!(
            (p.secure, p.host.as_str(), p.port, p.file.as_str()),
            (true, "::1", 9443, "/?x")
        );
        for bad in [
            "example.com/a",
            "ftp://example.com/",
            "http:///a",
            "http://h:port/",
        ] {
            assert_eq!(UrlParts::parse(bad), None, "{bad}");
        }
    }

    /// Every part of a rule must match; an empty expression matches anything
    /// (burp.Zx84.ZE, burp.Zw_3.Zq).
    #[test]
    fn an_advanced_rule_matches_on_protocol_host_port_and_file() {
        let scope = |rule| ScopeRules::with_advanced(Vec::new(), vec![rule], true);
        let s = scope(advanced(
            true,
            ScopeProtocol::Https,
            "^example\\.com$",
            "^443$",
            "^/app/.*",
        ));
        assert!(s.in_scope("https://example.com/app/x?y=1"));
        assert!(s.in_scope("https://EXAMPLE.com/APP/x"), "case-insensitive");
        assert!(!s.in_scope("http://example.com:443/app/x"), "protocol");
        assert!(!s.in_scope("https://sub.example.com/app/x"), "host");
        assert!(!s.in_scope("https://example.com:8443/app/x"), "port");
        assert!(!s.in_scope("https://example.com/other"), "file");
        assert!(!s.in_scope("not a url"));
        // Expressions are searched, not anchored, and the file includes the query.
        let s = scope(advanced(true, ScopeProtocol::Any, "example", "", "id=7"));
        assert!(s.in_scope("http://www.example.org:81/item?id=7"));
        assert!(!s.in_scope("http://www.example.org:81/item?id=8"));
        // An IP range selects literal IPv4 hosts only.
        let s = scope(advanced(true, ScopeProtocol::Any, "10.0.0-3.0/24", "", ""));
        assert!(s.in_scope("http://10.0.2.200/"));
        assert!(!s.in_scope("http://10.0.4.1/"));
        assert!(!s.in_scope("http://ten.example/"));
        // An invalid regex matches nothing, so it cannot widen the scope.
        let s = scope(advanced(true, ScopeProtocol::Any, "(", "", ""));
        assert!(!s.in_scope("http://example.com/"));
    }

    /// An invalid regex in the advanced list must not widen the scope (#737
    /// H2), and an IP-like file expression is a regex over the path (#737 H5).
    #[test]
    fn a_bad_expression_never_widens_and_file_is_a_regex() {
        // Invalid exclude host: the exclude still applies, to its other fields.
        let s = ScopeRules::with_advanced(
            Vec::new(),
            vec![
                advanced(true, ScopeProtocol::Any, "", "", ""),
                advanced(false, ScopeProtocol::Any, "(", "", "^/admin"),
            ],
            true,
        );
        assert!(
            !s.in_scope("https://a.test/admin/x"),
            "bad exclude still excludes"
        );
        assert!(
            s.in_scope("https://a.test/home"),
            "other fields still narrow it"
        );
        // Invalid include still matches nothing.
        let s = ScopeRules::with_advanced(
            Vec::new(),
            vec![advanced(true, ScopeProtocol::Any, "(", "", "")],
            true,
        );
        assert!(!s.in_scope("https://a.test/"));
        // A file expression that reads as an IP range is searched as a regex.
        let s = ScopeRules::with_advanced(
            Vec::new(),
            vec![advanced(true, ScopeProtocol::Any, "", "", "10.1.2.3")],
            true,
        );
        assert!(s.in_scope("https://a.test/v10.1.2.3/x"));
        assert!(!s.in_scope("https://a.test/other"));
    }

    #[test]
    fn advanced_mode_with_no_enabled_include_holds_nothing() {
        // #853: advanced on and no rules at all: every URL is out of scope,
        // as in Burp.
        let empty = ScopeRules::with_advanced(Vec::new(), Vec::new(), true);
        assert!(!empty.in_scope("https://example.com/"));
        assert!(!empty.in_scope("http://a.test:81/x?y=1"));
        assert!(!empty.in_scope("not a url"));
        // An exclude rule alone never widens scope.
        let exclude_only = ScopeRules::with_advanced(
            Vec::new(),
            vec![advanced(false, ScopeProtocol::Any, "example", "", "")],
            true,
        );
        assert!(!exclude_only.in_scope("https://example.com/"));
        assert!(!exclude_only.in_scope("https://other.test/"));
        // A disabled include rule does not count as an include.
        let mut disabled = advanced(true, ScopeProtocol::Any, "example", "", "");
        disabled.enabled = false;
        let s = ScopeRules::with_advanced(Vec::new(), vec![disabled], true);
        assert!(!s.in_scope("https://example.com/"));
        // Enabled includes are unchanged: match decides, exclude still wins.
        let s = ScopeRules::with_advanced(
            Vec::new(),
            vec![
                advanced(true, ScopeProtocol::Any, "example", "", ""),
                advanced(false, ScopeProtocol::Any, "example", "", "logout"),
            ],
            true,
        );
        assert!(s.in_scope("https://example.com/a"));
        assert!(!s.in_scope("https://example.com/logout"));
        assert!(!s.in_scope("https://other.test/a"));
        // #909: simple mode too, as in Burp.
        assert!(!ScopeRules::default().in_scope("https://example.com/"));
    }

    #[test]
    fn the_tree_shades_an_advanced_empty_scope_as_out_of_scope() {
        // #853 tree shading: the site map used to mark every host in scope
        // under an advanced scope with no enabled include, shading by
        // has_includes() alone, while History showed zero rows.
        let empty = ScopeRules::with_advanced(Vec::new(), Vec::new(), true);
        assert!(!empty.has_includes(), "no enabled include rule exists");
        assert!(empty.narrows(), "an advanced scope always narrows");
        assert!(!empty.tree_host_in_scope("https://example.com/"));
        let exclude_only = ScopeRules::with_advanced(
            Vec::new(),
            vec![advanced(false, ScopeProtocol::Any, "example", "", "")],
            true,
        );
        assert!(!exclude_only.tree_host_in_scope("https://example.com/"));
        // Advanced with an enabled include: matching hosts show in scope.
        let s = ScopeRules::with_advanced(
            Vec::new(),
            vec![advanced(true, ScopeProtocol::Any, "example", "", "")],
            true,
        );
        assert!(s.tree_host_in_scope("https://example.com/"));
        assert!(!s.tree_host_in_scope("https://other.test/"));
        // Simple mode is unchanged: no includes, everything shows in scope.
        let simple = ScopeRules::default();
        assert!(!simple.narrows());
        assert!(simple.tree_host_in_scope("https://example.com/"));
    }

    #[test]
    fn advanced_mode_decides_which_list_is_used() {
        let simple = vec![ScopeRule::include("simple.test", false)];
        let rules = vec![
            advanced(true, ScopeProtocol::Any, "^adv\\.test$", "", ""),
            advanced(false, ScopeProtocol::Any, "", "", "^/logout"),
            AdvancedScopeRule {
                enabled: false,
                ..advanced(true, ScopeProtocol::Any, "off\\.test", "", "")
            },
        ];
        let on = ScopeRules::with_advanced(simple.clone(), rules.clone(), true);
        assert!(on.in_scope("http://adv.test/a"));
        assert!(!on.in_scope("http://adv.test/logout"), "exclude wins");
        assert!(!on.in_scope("http://simple.test/"));
        assert!(!on.in_scope("http://off.test/"), "disabled rule");
        assert!(on.has_includes());
        assert_eq!(on.enabled_count(), 2);
        let off = ScopeRules::with_advanced(simple, rules, false);
        assert!(off.in_scope("http://simple.test/"));
        assert!(!off.in_scope("http://adv.test/a"));
        assert_eq!(off.enabled_count(), 1);
        assert_eq!(off.advanced_rules().len(), 3, "kept while not in use");
        // No include rule: everything not excluded is in scope, as for simple rules.
        let only_exclude = ScopeRules::with_advanced(
            Vec::new(),
            vec![advanced(false, ScopeProtocol::Http, "", "", "")],
            true,
        );
        // #853: an exclude-only advanced scope holds nothing at all now
        // (was: everything not excluded).
        assert!(!only_exclude.in_scope("https://any.test/"));
        assert!(!only_exclude.in_scope("http://any.test/"));
        assert!(!only_exclude.has_includes());
    }

    /// The rule Burp makes from a URL (burp.Zwq.Zt): exact host and port,
    /// everything under the path, query not included.
    #[test]
    fn a_url_becomes_an_advanced_rule_in_advanced_mode() {
        let rule =
            AdvancedScopeRule::from_url("https://a.example.com:8443/shop/cart?x=1", true).unwrap();
        assert_eq!(
            rule,
            advanced(
                true,
                ScopeProtocol::Https,
                "^a\\.example\\.com$",
                "^8443$",
                "^/shop/cart.*"
            )
        );
        let mut scope = ScopeRules::with_advanced(Vec::new(), Vec::new(), true);
        assert!(scope.add_url("http://b.test/x", true));
        assert!(
            scope.add_url("http://b.test/x", true),
            "a repeat is accepted"
        );
        assert_eq!(scope.advanced_rules().len(), 1, "and not added twice");
        assert!(!scope.add_url("b.test", true), "not a URL");
        assert!(scope.in_scope("http://b.test/x/y") && !scope.in_scope("https://b.test/x"));
        assert!(scope.rules().is_empty());
        let mut simple = ScopeRules::default();
        assert!(simple.add_url("b.test", false));
        assert_eq!(
            (simple.rules().len(), simple.rules()[0].include),
            (1, false)
        );
        // retain keeps the advanced side.
        scope.retain(|_| false);
        assert!(scope.advanced_mode() && scope.advanced_rules().len() == 1);
    }

    /// #1825: one answer for a site on another port, however the question is
    /// asked: by URL (live audit, session rules) or by exchange (the drop rule,
    /// the filters, the Logger).
    #[test]
    fn a_simple_rule_sees_the_real_port() {
        let ports = |scope: &ScopeRules, path: &str| -> Vec<u16> {
            let inside = |port: &u16| {
                let by_url = scope.in_scope(&format!("http://h.test:{port}{path}"));
                assert_eq!(
                    by_url,
                    scope.in_scope_exchange(false, "h.test", *port, path),
                    "{port}{path}"
                );
                by_url
            };
            [80, 3000, 3001].into_iter().filter(inside).collect()
        };
        let one =
            |pattern: &str, is_regex| ScopeRules::new(vec![ScopeRule::include(pattern, is_regex)]);
        let mut added = ScopeRules::default();
        added.add_origin(false, "h.test", 3000);
        assert_eq!(added.rules()[0].pattern, "http://h.test:3000/");
        assert_eq!(ports(&added, "/x"), [3000]);
        assert!(added.include_names_port(false, "h.test", 3000, "/x"));
        assert_eq!(ports(&one("http://h.test:3000/", false), "/x"), [3000]);
        assert_eq!(ports(&one("http://h.test/", false), "/x"), [80]);
        assert_eq!(ports(&one("http://h.test/a", false), "/x"), [0u16; 0]);
        // What older versions added stands for every port, but names none.
        let old = one("http://h.test", false);
        assert_eq!(ports(&old, "/x"), [80, 3000, 3001]);
        assert!(!old.include_names_port(false, "h.test", 3000, "/x"));
        assert_eq!(ports(&one("h.test/x", false), "/x"), [80, 3000, 3001]);
        assert_eq!(
            ports(&one("^http://h\\.test/(x|y)$", true), "/x"),
            [80, 3000, 3001]
        );
        let mut by_extension = ScopeRules::default();
        by_extension.add_url("http://h.test", true);
        assert_eq!(ports(&by_extension, "/x"), [80], "as Burp");
        // An exclude without a port is for all of them.
        let mut excluded = one("http://h.test", false);
        excluded.add_url("http://h.test/x", false);
        assert_eq!(ports(&excluded, "/x"), [0u16; 0]);
        assert_eq!(ports(&excluded, "/y"), [80, 3000, 3001]);
    }

    /// An issue has no port, and a WebSocket message of an older project.
    #[test]
    fn what_has_no_port_is_in_scope_with_its_host() {
        let mut scope = ScopeRules::default();
        scope.add_origin(false, "h.test", 3000);
        assert!(scope.in_scope_host("h.test", "/x") && !scope.in_scope_host("g.test", "/x"));
        assert!(
            scope.in_scope_host("h.test:3000", "/") && !scope.in_scope_host("h.test:3001", "/")
        );
        assert!(scope.in_scope_socket("h.test", None));
        assert!(scope.in_scope_socket("h.test", Some((false, 3000))));
        assert!(!scope.in_scope_socket("h.test", Some((true, 3000))));
        assert!(!scope.in_scope_socket("h.test", Some((false, 3001))));
        scope.add_origin(true, "::1", 9443);
        assert!(scope.in_scope_host("::1", "/") && scope.in_scope("https://[::1]:9443/"));
    }

    /// A recorded exchange is tested on its real port in both modes; adding
    /// its host to the scope puts the rule in the list that decides.
    #[test]
    fn recorded_exchanges_use_their_real_port() {
        let mut adv = ScopeRules::with_advanced(Vec::new(), Vec::new(), true);
        adv.add_origin(true, "app.test", 8443);
        adv.add_origin(true, "app.test:8443", 8443);
        assert_eq!(adv.advanced_rules().len(), 1);
        assert!(adv.rules().is_empty());
        assert!(adv.in_scope_exchange(true, "app.test", 8443, "/x?y"));
        assert!(adv.in_scope_exchange(true, "app.test:8443", 8443, ""));
        assert!(!adv.in_scope_exchange(true, "app.test", 443, "/x"));
        assert!(!adv.in_scope_exchange(false, "app.test", 8443, "/x"));
        assert!(
            adv.burp_in_scope("https://app.test:8443/") && !adv.burp_in_scope("https://b.test/")
        );
        let mut simple = ScopeRules::default();
        assert!(
            !simple.burp_in_scope("https://app.test/"),
            "an empty scope holds nothing"
        );
        let before = simple.cache_key();
        simple.add_origin(true, "app.test", 8443);
        simple.add_origin(true, "app.test", 8443);
        assert_eq!(simple.rules().len(), 1);
        assert!(simple.in_scope_exchange(true, "app.test", 8443, "/x"));
        assert!(!simple.in_scope_exchange(true, "other.test", 443, "/x"));
        assert_ne!(simple.cache_key(), before);
        assert_ne!(
            adv.cache_key(),
            ScopeRules::with_advanced(Vec::new(), Vec::new(), true).cache_key()
        );
        assert_eq!(ScopeProtocol::from_key("HTTPS"), Some(ScopeProtocol::Https));
        assert_eq!(ScopeProtocol::from_key("ftp"), None);
    }

    /// A recorded IPv6 host may carry its brackets, with or without the port
    /// (#737 H3): the rule must read `https://[::1]:9443/`, not `[[::1]]`.
    #[test]
    fn a_bracketed_ipv6_origin_is_added_once_and_matches() {
        for host in ["::1", "[::1]", "[::1]:9443"] {
            let mut adv = ScopeRules::with_advanced(Vec::new(), Vec::new(), true);
            adv.add_origin(true, host, 9443);
            assert_eq!(adv.advanced_rules().len(), 1, "{host}");
            assert!(adv.in_scope("https://[::1]:9443/"), "{host}");
            assert!(adv.in_scope_exchange(true, host, 9443, "/x"), "{host}");
            assert!(!adv.in_scope("https://[::1]:9444/"), "{host}");
            assert!(!adv.in_scope("https://other.test:9443/"), "{host}");
        }
    }

    /// #909: "all traffic until a scope is set" is said with its own call,
    /// not read from an empty scope.
    #[test]
    fn unscoped_traffic_is_explicit() {
        let empty = ScopeRules::default();
        assert!(!empty.in_scope("https://a.test/"));
        assert!(empty.in_scope_or_unscoped("https://a.test/"));
        let set = ScopeRules::new(vec![ScopeRule::include("a.test", false)]);
        assert!(set.in_scope_or_unscoped("https://a.test/"));
        assert!(!set.in_scope_or_unscoped("https://b.test/"));
        let advanced = ScopeRules::with_advanced(Vec::new(), Vec::new(), true);
        assert!(!advanced.in_scope_or_unscoped("https://a.test/"), "#853");
    }

    #[test]
    fn push_and_retain_recompile() {
        let mut rules = ScopeRules::default();
        rules.push(ScopeRule::include("^https://a\\.test/", true));
        assert!(rules.in_scope("https://a.test/x"));
        assert!(!rules.in_scope("https://b.test/x"));
        rules.push(ScopeRule::include("^https://b\\.test/", true));
        rules.retain(|r| r.pattern.contains("b\\.test"));
        assert!(rules.in_scope("https://b.test/x"));
        rules.retain(|_| false);
        assert!(
            !rules.in_scope("https://a.test/x"),
            "no include, nothing in scope (#909)"
        );
    }

    /// #911: a `|` inside a pattern must not make two different rule lists
    /// share a cache key.
    #[test]
    fn cache_key_keeps_pipe_separated_lists_apart() {
        let one = ScopeRules::new(vec![ScopeRule {
            enabled: true,
            include: true,
            pattern: "a|truetruefalseb".to_string(),
            is_regex: false,
        }]);
        let two = ScopeRules::new(vec![
            ScopeRule::include("a", false),
            ScopeRule::include("b", false),
        ]);
        assert_ne!(one.cache_key(), two.cache_key());
    }

    /// #915: the marker include cannot match, so the history can explain an
    /// empty in-scope table instead of showing a blank one.
    #[test]
    fn admits_nothing_sees_through_the_never_matching_marker() {
        let advanced_marker = ScopeRules::with_advanced(
            Vec::new(),
            vec![advanced(true, ScopeProtocol::Any, NEVER_MATCHING, "", "")],
            true,
        );
        assert!(advanced_marker.has_includes());
        assert!(advanced_marker.admits_nothing());
        let simple_marker = ScopeRules::new(vec![ScopeRule {
            enabled: true,
            include: true,
            pattern: NEVER_MATCHING.to_string(),
            is_regex: true,
        }]);
        assert!(simple_marker.has_includes());
        assert!(simple_marker.admits_nothing());
        // A real include beside the marker means something can match.
        let mixed = ScopeRules::with_advanced(
            Vec::new(),
            vec![
                advanced(true, ScopeProtocol::Any, NEVER_MATCHING, "", ""),
                advanced(true, ScopeProtocol::Any, "example", "", ""),
            ],
            true,
        );
        assert!(!mixed.admits_nothing());
        // A simple scope with no includes admits nothing either (#909).
        assert!(ScopeRules::default().admits_nothing());
        // Advanced mode with no include admits nothing (#853).
        assert!(ScopeRules::with_advanced(Vec::new(), Vec::new(), true).admits_nothing());
    }

    /// #1064: an include that cannot match is as good as the marker.
    #[test]
    fn admits_nothing_sees_includes_that_cannot_match() {
        let adv = |rule| ScopeRules::with_advanced(Vec::new(), vec![rule], true);
        // An invalid regular expression in any field of an include.
        assert!(adv(advanced(true, ScopeProtocol::Any, "(unclosed", "", "")).admits_nothing());
        assert!(adv(advanced(true, ScopeProtocol::Any, "", "(unclosed", "")).admits_nothing());
        assert!(adv(advanced(true, ScopeProtocol::Any, "", "", "[bad")).admits_nothing());
        // The marker in the port or file field.
        assert!(adv(advanced(true, ScopeProtocol::Any, "", NEVER_MATCHING, "")).admits_nothing());
        assert!(adv(advanced(true, ScopeProtocol::Any, "", "", NEVER_MATCHING)).admits_nothing());
        // An Unknown protocol on an include.
        assert!(adv(advanced(true, ScopeProtocol::Unknown, "example", "", "")).admits_nothing());
        // A real include beside them, or a rule that can match, admits.
        let mixed = ScopeRules::with_advanced(
            Vec::new(),
            vec![
                advanced(true, ScopeProtocol::Unknown, "example", "", ""),
                advanced(true, ScopeProtocol::Any, "(unclosed", "", ""),
                advanced(true, ScopeProtocol::Https, "example", "", ""),
            ],
            true,
        );
        assert!(!mixed.admits_nothing());
        assert!(!adv(advanced(true, ScopeProtocol::Any, "example", "", "")).admits_nothing());
        // A disabled or exclude rule is not an include; the scope still has none.
        assert!(adv(advanced(false, ScopeProtocol::Any, "example", "", "")).admits_nothing());
        assert!(
            adv(advanced(true, ScopeProtocol::Any, "example", "", ""))
                .in_scope("https://example/x")
        );
        // Simple list: invalid regex and blank pattern.
        let simple =
            |pattern: &str, is_regex| ScopeRules::new(vec![ScopeRule::include(pattern, is_regex)]);
        assert!(simple("(unclosed", true).admits_nothing());
        // A blank include is never compiled: it is no include, so the scope
        // holds nothing (#909) and the history says so.
        assert!(simple("  ", false).admits_nothing());
        assert!(!simple("  ", false).in_scope("https://example/x"));
        assert!(!simple("  ", false).has_includes());
        // ...and beside an include that cannot match it changes nothing.
        let blank_and_bad = ScopeRules::new(vec![
            ScopeRule::include("  ", false),
            ScopeRule::include("(unclosed", true),
        ]);
        assert!(blank_and_bad.admits_nothing());
        assert!(
            !simple("(unclosed", false).admits_nothing(),
            "a literal text can match"
        );
        assert!(!simple("example", false).admits_nothing());
        let both = ScopeRules::new(vec![
            ScopeRule::include("(unclosed", true),
            ScopeRule::include("example", false),
        ]);
        assert!(!both.admits_nothing());
    }
}
