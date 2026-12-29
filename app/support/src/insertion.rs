// Insertion point vocabulary, moved from core insertion.rs (L8, issue #38):
// the kinds, the point type, wording, skip lists and type names. Pure data
// and string logic over support::util, so modules that only name points
// (stored) no longer pull scan into their graph. The builder and payload
// placement stay in core insertion.rs.

use crate::util;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IpKind {
    Query,
    Body,
    /// JSON value at a path of object keys / array indices.
    Json(Vec<String>),
    /// multipart/form-data part `index` (0-based); `filename` is set for a
    /// file-upload part (burp.Zsdt / Ziqg, the parts with a filename attribute).
    Multipart {
        index: usize,
        filename: Option<String>,
    },
    /// The filename attribute of multipart/form-data part `index`
    /// (Montoya PARAM_MULTIPART_ATTR): the point's value is the filename.
    MultipartFilename {
        index: usize,
    },
    /// A cookie in the Cookie header (Zg6r.COOKIE).
    Cookie,
    /// A request header value (Zbg8.HEADER); added when absent (Referer).
    Header,
    /// '/'-separated path segment index (Zg6r.PATH_FOLDER_PARAM).
    PathFolder(usize),
    /// '/'-separated path segment index of the last segment (PATH_FILENAME_PARAM).
    PathFilename(usize),
    /// The whole body of an XML or JSON request (Zbg8.ENTIRE_BODY, Zuq.ZT).
    EntireBody,
    /// Text of an XML element, raw range `start..end` (Zbg8.XML_PARAM from the
    /// request parser, burp.Zhjs: a text token, or the empty value between a
    /// start tag and its end tag).
    XmlParam {
        start: usize,
        end: usize,
    },
    /// A self-closing XML element turned into `<tag>value</tag>`
    /// (Zbg8.XML_PARAM, Zuq.addStandaloneTagInsertionPoint): `close` is
    /// where `/>` starts (spaces before `/` included), `end` is just after
    /// the `>`.
    XmlTag {
        close: usize,
        end: usize,
    },
    /// Value of an XML attribute, raw range `start..end` inside its quotes
    /// (Zbg8.XML_ATTR).
    XmlAttr {
        start: usize,
        end: usize,
    },
    /// Name of an added `1=1` parameter (Zbg8.PARAM_NAME_*, Zuq.Zp).
    ParamName(NameSite),
    /// A Base64 (or Base64url) value decoded from its parent
    /// (Zbg8.BASE64_ENCODED / BASE64URL_ENCODED, Zuq.ZS). Always nested.
    Base64 {
        url: bool,
    },
    /// An argument value of a GraphQL document held by the parent (a JSON
    /// `query` value or a `query` parameter). For a string it is the
    /// literal's content, raw range `start..end` inside its quotes, and the
    /// payload is written GraphQL-escaped. For a number (`bare`) the range
    /// is the whole literal: a payload that is a number takes its place as
    /// it is, any other as a quoted string, so that the document stays one
    /// the server can read. Always nested.
    GraphqlArg {
        start: usize,
        end: usize,
        bare: bool,
    },
    /// A point an extension provides (Montoya's `AuditInsertionPointProvider`,
    /// the old API's `IScannerInsertionPointProvider`): the extension builds
    /// the request, with any encoding of its own. Never nested.
    Extension(ExtensionPoint),
}

/// The extension's side of an [`IpKind::Extension`] point.
#[derive(Clone)]
pub struct ExtensionPoint(
    pub std::sync::Arc<dyn BuildsPoint>,
    /// Where its requests that are not text are kept.
    pub std::sync::Arc<BinaryBuilds>,
);

impl ExtensionPoint {
    /// The request with `payload` at the point as text, which the checks
    /// work on. The bytes of one that is not text are kept beside it.
    pub fn build_text(&self, payload: &[u8]) -> Option<String> {
        match String::from_utf8(self.0.build(payload)?) {
            Ok(text) => Some(text),
            Err(e) => {
                let raw = e.into_bytes();
                let text = String::from_utf8_lossy(&raw).into_owned();
                self.1.keep(text.clone(), raw);
                Some(text)
            }
        }
    }
}

/// The latest requests extensions built whose bytes are not text, by the
/// text the checks have of them: the bytes are sent in the text's place. Of
/// two with the same text the later one counts.
#[derive(Default)]
pub struct BinaryBuilds(crate::sync::Mutex<Builds>);

#[derive(Default)]
struct Builds {
    kept: std::collections::VecDeque<(String, std::sync::Arc<[u8]>)>,
    /// Of the texts and the bytes together.
    size: usize,
}

impl BinaryBuilds {
    /// A request is sent, sent again and reported soon after it was built.
    /// This is many times what the scans have under way together.
    const KEPT: usize = 1024;
    const SIZE: usize = 64 << 20;

    fn keep(&self, text: String, raw: Vec<u8>) {
        let mut builds = self.0.lock();
        if let Some(at) = builds.kept.iter().rposition(|(t, _)| *t == text) {
            builds.remove(at);
        }
        builds.size += text.len() + raw.len();
        builds.kept.push_back((text, raw.into()));
        while builds.kept.len() > Self::KEPT || (builds.size > Self::SIZE && builds.kept.len() > 1)
        {
            builds.remove(0);
        }
    }

    /// The bytes of the request whose text is `text`.
    pub fn raw_of(&self, text: &[u8]) -> Option<std::sync::Arc<[u8]>> {
        let builds = self.0.lock();
        (builds.kept.iter().rev())
            .find(|(t, _)| t.as_bytes() == text)
            .map(|(_, raw)| raw.clone())
    }
}

impl Builds {
    fn remove(&mut self, at: usize) {
        if let Some((text, raw)) = self.kept.remove(at) {
            self.size -= text.len() + raw.len();
        }
    }
}

/// Builds the request of an extension's insertion point.
pub trait BuildsPoint: Send + Sync {
    /// The extension's request with `payload` at the point; None when it
    /// fails or is gone.
    fn build(&self, payload: &[u8]) -> Option<Vec<u8>>;
    /// Whether the point is one of `extension`'s own.
    fn is_from(&self, extension: &std::sync::Arc<dyn crate::ext::ProxyHooks>) -> bool;
}

impl PartialEq for ExtensionPoint {
    fn eq(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for ExtensionPoint {}

/// The same text for every such point: a point is recognized across items by
/// its kind's text, name and value.
impl std::fmt::Debug for ExtensionPoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ExtensionPoint")
    }
}

/// Where a parameter-name point adds its `1=1` parameter (Zuq.Zp).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameSite {
    /// `1=1` added to the query string (PARAM_NAME_URL).
    Url,
    /// `1=1` added to a URL-encoded body (PARAM_NAME_BODY_URL_ENCODED).
    Body,
    /// A part named `1` added to a multipart body (PARAM_NAME_BODY_MULTIPART).
    Multipart,
    /// `/1` appended to a `.php` path (Zuq.addPhpFileRequestInsertionPoint,
    /// typed PARAM_NAME_URL).
    PhpPathInfo,
}

/// Burp's point type (burp.Zbg8) of a kind: what the wording (Zsg0), the
/// skip lists (burp.Zsc3.ZQ) and the encoders (burp.Zfw9) key on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PointType {
    UrlParam,
    BodyParamUrlEncoded,
    BodyParamMultipart,
    Cookie,
    XmlParam,
    XmlAttr,
    PathFolder,
    PathFilename,
    JsonParam,
    ParamNameUrl,
    ParamNameBodyUrlEncoded,
    ParamNameBodyMultipart,
    Header,
    EntireBody,
    Base64,
    Base64Url,
    MultipartAttr,
    /// An extension's own point (EXTENSION_PROVIDED).
    Extension,
}

impl PointType {
    /// The Montoya `AuditInsertionPointType` an extension sees for a point
    /// of this type (#968), also the legacy `INS_` constant the sidecar maps
    /// it to. Multipart part values are body parameters (Burp keeps
    /// PARAM_MULTIPART_ATTR for attributes such as filename). A nested
    /// Base64 point has no Montoya type and stays EXTENSION_PROVIDED.
    pub fn montoya_type(self) -> &'static str {
        match self {
            PointType::UrlParam => "PARAM_URL",
            PointType::BodyParamUrlEncoded | PointType::BodyParamMultipart => "PARAM_BODY",
            PointType::Cookie => "PARAM_COOKIE",
            PointType::XmlParam => "PARAM_XML",
            PointType::XmlAttr => "PARAM_XML_ATTR",
            PointType::PathFolder => "URL_PATH_FOLDER",
            PointType::PathFilename => "URL_PATH_FILENAME",
            PointType::JsonParam => "PARAM_JSON",
            PointType::ParamNameUrl => "PARAM_NAME_URL",
            PointType::ParamNameBodyUrlEncoded | PointType::ParamNameBodyMultipart => {
                "PARAM_NAME_BODY"
            }
            PointType::Header => "HEADER",
            PointType::EntireBody => "ENTIRE_BODY",
            PointType::Base64 | PointType::Base64Url | PointType::Extension => "EXTENSION_PROVIDED",
            PointType::MultipartAttr => "PARAM_MULTIPART_ATTR",
        }
    }
}

impl IpKind {
    pub fn point_type(&self) -> PointType {
        match self {
            IpKind::Query => PointType::UrlParam,
            IpKind::Body => PointType::BodyParamUrlEncoded,
            IpKind::Json(_) => PointType::JsonParam,
            IpKind::Multipart { .. } => PointType::BodyParamMultipart,
            IpKind::MultipartFilename { .. } => PointType::MultipartAttr,
            IpKind::Cookie => PointType::Cookie,
            IpKind::Header => PointType::Header,
            IpKind::PathFolder(_) => PointType::PathFolder,
            IpKind::PathFilename(_) => PointType::PathFilename,
            IpKind::EntireBody => PointType::EntireBody,
            IpKind::XmlParam { .. } | IpKind::XmlTag { .. } => PointType::XmlParam,
            IpKind::XmlAttr { .. } => PointType::XmlAttr,
            // Montoya has no GraphQL type; the argument sits in the JSON
            // (or URL) value that holds the document.
            IpKind::GraphqlArg { .. } => PointType::JsonParam,
            IpKind::ParamName(NameSite::Url | NameSite::PhpPathInfo) => PointType::ParamNameUrl,
            IpKind::ParamName(NameSite::Body) => PointType::ParamNameBodyUrlEncoded,
            IpKind::ParamName(NameSite::Multipart) => PointType::ParamNameBodyMultipart,
            IpKind::Base64 { url: false } => PointType::Base64,
            IpKind::Base64 { url: true } => PointType::Base64Url,
            IpKind::Extension(_) => PointType::Extension,
        }
    }
}

#[derive(Clone, Debug)]
pub struct InsertionPoint {
    pub kind: IpKind,
    pub name: String,
    /// The base value: decoded for the kinds Burp decodes (form body, XML,
    /// Base64, nested URL parameters); a query or cookie value is kept as
    /// sent (see [`InsertionPoint::decoded_value`]).
    pub value: String,
    /// The value as the request wrote it, when `value` is its decoded form
    /// (a form body or nested URL parameter). See [`InsertionPoint::raw_value`].
    pub sent: Option<String>,
    /// Which of the URL, body or nested URL parameters called `name` this is,
    /// from 0: a payload goes in that one only.
    pub occurrence: usize,
    /// For a nested point (burp.Zhs3), the point whose decoded value holds it.
    pub parent: Option<Box<InsertionPoint>>,
}

impl InsertionPoint {
    pub fn new(kind: IpKind, name: impl Into<String>, value: impl Into<String>) -> Self {
        InsertionPoint {
            kind,
            name: name.into(),
            value: value.into(),
            sent: None,
            occurrence: 0,
            parent: None,
        }
    }

    pub fn nested(
        parent: &InsertionPoint,
        kind: IpKind,
        name: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        InsertionPoint {
            kind,
            name: name.into(),
            value: value.into(),
            sent: None,
            occurrence: 0,
            parent: Some(Box::new(parent.clone())),
        }
    }

    /// The same point as parameter `occurrence` of its name.
    pub fn at_occurrence(mut self, occurrence: usize) -> Self {
        self.occurrence = occurrence;
        self
    }

    /// The same point with the value as the request wrote it.
    pub fn sent_as(mut self, raw: &str) -> Self {
        self.sent = Some(raw.to_string());
        self
    }

    /// The base value as the request wrote it, where that is known: what a
    /// request that keeps the value has to send. `value` for the kinds that
    /// keep theirs undecoded.
    pub fn raw_value(&self) -> &str {
        self.sent.as_deref().unwrap_or(&self.value)
    }

    /// The base value as Burp's point encoder decodes it (burp.Zr4u runs
    /// the type's Zifl decoder over the raw value): a query parameter or a
    /// cookie URL-decoded, every other kind as stored.
    pub fn decoded_value(&self) -> String {
        match (&self.kind, &self.parent) {
            (IpKind::Query | IpKind::Cookie, None) => util::url_decode(&self.value),
            _ => self.value.clone(),
        }
    }

    /// The content nested points of this one index into: the decoded value,
    /// trimmed (burp.Zuq.ZV: `Zy().trim()`).
    pub fn nested_content(&self) -> String {
        self.decoded_value().trim().to_string()
    }

    /// The points from the outermost to this one (burp.Zhs3.Zn: the parent's
    /// list, then the child's).
    pub fn chain(&self) -> Vec<&InsertionPoint> {
        let mut v = vec![self];
        let mut cur = self;
        while let Some(p) = cur.parent.as_deref() {
            v.push(p);
            cur = p;
        }
        v.reverse();
        v
    }

    /// burp.Zsg0.ZD: "value of the q request parameter", "Base64-decoded
    /// value of the data parameter", "name of an arbitrarily supplied URL
    /// parameter", ...
    pub fn describe(&self) -> String {
        describe_chain(&self.chain(), true, false)
    }

    /// burp.Zsg0.ZD(…, true, true), as Burp's issue texts print it: "value
    /// of the <b>q</b> request parameter".
    pub fn describe_bold(&self) -> String {
        describe_chain(&self.chain(), true, true)
    }

    /// burp.Zsg0.Zj: "q parameter", "sid cookie", "request body", ...;
    /// `bold` wraps the name in `<b>` as Burp's issue texts do.
    pub fn describe_short(&self, bold: bool) -> String {
        describe_chain(&self.chain(), false, bold)
    }

    /// True when Burp's skip_server_side_injection_for_parameters list
    /// matches this point (burp.Ziqf.Zr -> Ze9d.Ze: the point's own type,
    /// name and value; ancestors are not consulted).
    pub fn skips_server_side(&self) -> bool {
        rule_hits(SKIP_SERVER_SIDE, self)
    }
}

// ---------------------------------------------------------------- wording

/// burp.Zsg0.Zy (short form) and Zsg0.ZX (`value_form`) for one point.
pub fn point_label(t: PointType, name: &str, value_form: bool, bold: bool) -> String {
    // Zsg0.Zj(…, html, bold): the name HTML-escaped (Zucz.ZL) inside <b>.
    let n = if bold {
        format!("<b>{}</b>", util::html_encode(name))
    } else {
        name.to_string()
    };
    let named = |what: &str| {
        if value_form {
            format!("value of the {n} {what}")
        } else {
            format!("{n} {what}")
        }
    };
    match t {
        PointType::UrlParam | PointType::BodyParamUrlEncoded | PointType::BodyParamMultipart => {
            if value_form {
                format!("value of the {n} request parameter")
            } else {
                format!("{n} parameter")
            }
        }
        PointType::Cookie => named("cookie"),
        PointType::XmlParam => named("XML parameter"),
        PointType::XmlAttr => named("XML attribute"),
        PointType::Header => named("HTTP header"),
        PointType::JsonParam => named("JSON parameter"),
        PointType::Extension => named("insertion point of an extension"),
        PointType::ParamNameUrl => "name of an arbitrarily supplied URL parameter".into(),
        PointType::ParamNameBodyUrlEncoded | PointType::ParamNameBodyMultipart => {
            "name of an arbitrarily supplied body parameter".into()
        }
        // Zsg0 case 13 appends the folder's name (no bold) to the label;
        // WebProbe names folders "URL path folder N" already.
        PointType::PathFolder => {
            let num = name.strip_prefix("URL path folder ").unwrap_or(name);
            if value_form {
                format!("value of the URL path folder {num}")
            } else {
                format!("URL path folder {num}")
            }
        }
        PointType::PathFilename => if value_form {
            "value of the URL path filename"
        } else {
            "URL path filename"
        }
        .into(),
        PointType::EntireBody => if value_form {
            "value of the request body"
        } else {
            "request body"
        }
        .into(),
        PointType::Base64 => "Base64-decoded value".into(),
        PointType::Base64Url => "Base64Url-decoded value".into(),
        PointType::MultipartAttr => {
            if value_form {
                format!("filename of the {n} multipart parameter")
            } else {
                format!("{n} multipart parameter filename")
            }
        }
    }
}

/// burp.Zsg0.ZH: innermost point first; a Base64 level is followed by
/// " of the ", any other by " within the " (", within the " from three
/// levels on).
pub fn describe_chain(chain: &[&InsertionPoint], value_form: bool, bold: bool) -> String {
    let n = chain.len();
    let mut s = String::new();
    for i in (0..n).rev() {
        let t = chain[i].kind.point_type();
        if matches!(chain[i].kind, IpKind::GraphqlArg { .. }) {
            // Not a Burp point type (its Montoya type is JSON parameter):
            // named for what it is.
            let name = if bold {
                format!("<b>{}</b>", util::html_encode(&chain[i].name))
            } else {
                chain[i].name.clone()
            };
            s.push_str(&if value_form && i == n - 1 {
                format!("value of the {name} GraphQL argument")
            } else {
                format!("{name} GraphQL argument")
            });
        } else {
            s.push_str(&point_label(
                t,
                &chain[i].name,
                value_form && i == n - 1,
                bold,
            ));
        }
        if n > 1 && i > 0 {
            if matches!(t, PointType::Base64 | PointType::Base64Url) {
                s.push_str(" of the ");
            } else {
                if n > 2 {
                    s.push(',');
                }
                s.push_str(" within the ");
            }
        }
    }
    s
}

// ---------------------------------------------------------------- skip lists

/// The `parameter` of a skip rule (burp.Zsc3.ZQ: the rule's type matched
/// against the point type; `any_parameter` matches every type).
#[derive(Clone, Copy)]
enum RuleParam {
    Any,
    Body,
    Cookie,
    XmlAttr,
}

/// `match_type` of a skip rule on the parameter name (burp.Zsc3.Ze):
/// `is` compares ignoring case; `matches_regex` runs Matcher.find() with
/// CASE_INSENSITIVE|DOTALL (burp.Zx6z, flags 34). Every shipped regex is
/// `<literal>.*`, so find() is "contains the literal, ignoring case".
#[derive(Clone, Copy)]
enum RuleMatch {
    Is(&'static str),
    Contains(&'static str),
}

/// AuditDefaults.json scanner.ignored_insertion_points.skip_all_tests_for_parameters.
const SKIP_ALL: &[(RuleParam, RuleMatch)] = &[
    (RuleParam::XmlAttr, RuleMatch::Is("version")),
    (RuleParam::XmlAttr, RuleMatch::Is("encoding")),
    (RuleParam::XmlAttr, RuleMatch::Is("standalone")),
    (RuleParam::XmlAttr, RuleMatch::Contains("xmlns")),
    (RuleParam::XmlAttr, RuleMatch::Is("xml:lang")),
    (RuleParam::XmlAttr, RuleMatch::Is("lang")),
    (RuleParam::Cookie, RuleMatch::Is("_ga")),
    (RuleParam::Cookie, RuleMatch::Is("_gid")),
    (RuleParam::Cookie, RuleMatch::Is("_gat")),
    (RuleParam::Cookie, RuleMatch::Contains("_ga_")),
    (RuleParam::Cookie, RuleMatch::Contains("_gac_")),
    (RuleParam::Cookie, RuleMatch::Contains("awsalb")),
];

/// AuditDefaults.json scanner.ignored_insertion_points.skip_server_side_injection_for_parameters.
const SKIP_SERVER_SIDE: &[(RuleParam, RuleMatch)] = &[
    (RuleParam::Cookie, RuleMatch::Contains("aspsessionid")),
    (RuleParam::Cookie, RuleMatch::Is("asp.net_sessionid")),
    (RuleParam::Body, RuleMatch::Is("__eventtarget")),
    (RuleParam::Body, RuleMatch::Is("__eventargument")),
    (RuleParam::Body, RuleMatch::Is("__viewstate")),
    (RuleParam::Body, RuleMatch::Is("__eventvalidation")),
    (RuleParam::Any, RuleMatch::Is("jsessionid")),
    (RuleParam::Cookie, RuleMatch::Is("cfid")),
    (RuleParam::Cookie, RuleMatch::Is("cftoken")),
    (RuleParam::Cookie, RuleMatch::Is("PHPSESSID")),
    (RuleParam::Cookie, RuleMatch::Is("session_id")),
];

fn rule_param_matches(param: RuleParam, t: PointType) -> bool {
    match param {
        RuleParam::Any => true,
        // burp.Zr2c: body_parameter covers URL-encoded and multipart body
        // parameters (and multipart attributes), not JSON or XML.
        RuleParam::Body => matches!(
            t,
            PointType::BodyParamUrlEncoded | PointType::BodyParamMultipart
        ),
        RuleParam::Cookie => t == PointType::Cookie,
        RuleParam::XmlAttr => t == PointType::XmlAttr,
    }
}

fn rule_hits(rules: &[(RuleParam, RuleMatch)], p: &InsertionPoint) -> bool {
    let t = p.kind.point_type();
    rules.iter().any(|(param, m)| {
        rule_param_matches(*param, t)
            && match m {
                RuleMatch::Is(x) => p.name.eq_ignore_ascii_case(x),
                RuleMatch::Contains(x) => p
                    .name
                    .to_ascii_lowercase()
                    .contains(&x.to_ascii_lowercase()),
            }
    })
}

/// burp.Zb9c: the skip-all list vetoes a point when it matches the point or
/// any point it is nested in.
pub fn skipped_by_skip_all(p: &InsertionPoint) -> bool {
    p.chain().iter().any(|q| rule_hits(SKIP_ALL, q))
}

/// One rule of a scan configuration's ignored-insertion-point lists, as
/// Burp writes it (`{"enabled", "parameter", "item", "match_type",
/// "expression"}`): a configuration that sets
/// `scanner.ignored_insertion_points.*` replaces the built-in lists above
/// with its own rules (#1303; "Audit coverage - maximum" empties both).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParamRule {
    pub enabled: bool,
    /// `any_parameter`, `url_parameter`, `body_parameter`, `cookie`,
    /// `xml_attribute`, `xml_element`, `json_parameter`, `http_header`,
    /// `param_name`.
    pub parameter: String,
    /// `name` or `value`.
    pub item: String,
    /// `is`, `contains` or `matches_regex`.
    pub match_type: String,
    pub expression: String,
}

impl ParamRule {
    /// A rule from Burp's JSON; `None` when a field is missing or of the
    /// wrong type.
    pub fn from_json(v: &serde_json::Value) -> Option<ParamRule> {
        let text = |k: &str| {
            v.get(k)
                .and_then(serde_json::Value::as_str)
                .map(str::to_string)
        };
        Some(ParamRule {
            enabled: v
                .get("enabled")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(true),
            parameter: text("parameter")?,
            item: text("item").unwrap_or_else(|| "name".into()),
            match_type: text("match_type")?,
            expression: text("expression")?,
        })
    }

    /// Every rule of a Burp list; entries that cannot be read are dropped.
    pub fn list_from_json(v: &serde_json::Value) -> Option<Vec<ParamRule>> {
        Some(
            v.as_array()?
                .iter()
                .filter_map(ParamRule::from_json)
                .collect(),
        )
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "enabled": self.enabled,
            "parameter": self.parameter,
            "item": self.item,
            "match_type": self.match_type,
            "expression": self.expression,
        })
    }

    fn param_matches(&self, t: PointType) -> bool {
        match self.parameter.as_str() {
            "any_parameter" | "any" => true,
            "url_parameter" => t == PointType::UrlParam,
            "body_parameter" => matches!(
                t,
                PointType::BodyParamUrlEncoded | PointType::BodyParamMultipart
            ),
            "cookie" => t == PointType::Cookie,
            "xml_attribute" => t == PointType::XmlAttr,
            "xml_element" => t == PointType::XmlParam,
            "json_parameter" => t == PointType::JsonParam,
            "http_header" => t == PointType::Header,
            "param_name" => matches!(
                t,
                PointType::ParamNameUrl
                    | PointType::ParamNameBodyUrlEncoded
                    | PointType::ParamNameBodyMultipart
            ),
            _ => false,
        }
    }

    /// Whether the rule matches `p` itself (burp.Zsc3.Ze): `is` ignores
    /// case; `matches_regex` is a case-insensitive find, as Burp's
    /// CASE_INSENSITIVE|DOTALL Matcher.find(); an invalid regex matches
    /// nothing.
    pub fn hits(&self, p: &InsertionPoint) -> bool {
        if !self.enabled || !self.param_matches(p.kind.point_type()) {
            return false;
        }
        let subject = if self.item == "value" {
            p.decoded_value()
        } else {
            p.name.clone()
        };
        match self.match_type.as_str() {
            "is" => subject.eq_ignore_ascii_case(&self.expression),
            "contains" => subject
                .to_ascii_lowercase()
                .contains(&self.expression.to_ascii_lowercase()),
            "matches_regex" => regex::RegexBuilder::new(&self.expression)
                .case_insensitive(true)
                .dot_matches_new_line(true)
                .size_limit(1 << 20)
                .build()
                .is_ok_and(|r| r.is_match(&subject)),
            _ => false,
        }
    }
}

/// [`skipped_by_skip_all`] with a configuration's own list in place of the
/// built-in one when it has one.
pub fn skipped_by_skip_all_with(p: &InsertionPoint, rules: Option<&[ParamRule]>) -> bool {
    match rules {
        None => skipped_by_skip_all(p),
        Some(rules) => p.chain().iter().any(|q| rules.iter().any(|r| r.hits(q))),
    }
}

impl InsertionPoint {
    /// [`InsertionPoint::skips_server_side`] with a configuration's own
    /// list in place of the built-in one when it has one.
    pub fn skips_server_side_with(&self, rules: Option<&[ParamRule]>) -> bool {
        match rules {
            None => self.skips_server_side(),
            Some(rules) => rules.iter().any(|r| r.hits(self)),
        }
    }
}

// ---------------------------------------------------------------- vetoes

/// One Burp insertion point type: what a project stores when the type is
/// switched off, the Settings label, and Burp's own configuration key
/// (`scanner.insertion_point_types.<burp>`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InsertionType {
    pub key: &'static str,
    pub label: &'static str,
    pub burp: &'static str,
}

/// Every insertion point type, in the order Burp's settings list them.
/// This is the single table: the settings UI, the Burp configuration import
/// and export, and [`insertion_type`] all read it.
pub static INSERTION_TYPES: [InsertionType; 8] = [
    InsertionType {
        key: "url",
        label: "URL parameter values",
        burp: "insert_url_params",
    },
    InsertionType {
        key: "body",
        label: "Body parameter values",
        burp: "insert_body_params",
    },
    InsertionType {
        key: "cookie",
        label: "Cookie parameter values",
        burp: "insert_cookies",
    },
    InsertionType {
        key: "param_name",
        label: "Parameter name",
        burp: "insert_param_name",
    },
    InsertionType {
        key: "header",
        label: "HTTP headers",
        burp: "insert_http_headers",
    },
    InsertionType {
        key: "entire_body",
        label: "Entire body",
        burp: "insert_entire_body",
    },
    InsertionType {
        key: "folder",
        label: "URL path folders",
        burp: "insert_url_path_folders",
    },
    InsertionType {
        key: "filename",
        label: "URL path filename",
        burp: "insert_url_path_filename",
    },
];

/// The insertion point type of a base point (burp.Zwez's Zick list); None
/// for kinds that only exist nested (Zick lets every nested point through).
pub fn insertion_type(kind: &IpKind) -> Option<&'static InsertionType> {
    let key = match kind {
        IpKind::Query => "url",
        IpKind::Body
        | IpKind::Json(_)
        | IpKind::Multipart { .. }
        | IpKind::MultipartFilename { .. }
        | IpKind::XmlParam { .. }
        | IpKind::XmlTag { .. }
        | IpKind::XmlAttr { .. } => "body",
        IpKind::Cookie => "cookie",
        IpKind::Header => "header",
        IpKind::PathFolder(_) => "folder",
        IpKind::PathFilename(_) => "filename",
        IpKind::EntireBody => "entire_body",
        IpKind::ParamName(_) => "param_name",
        IpKind::Base64 { .. } | IpKind::GraphqlArg { .. } | IpKind::Extension(_) => return None,
    };
    INSERTION_TYPES.iter().find(|t| t.key == key)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #968: every kind maps to a Montoya type name, and the names are ones
    /// AuditInsertionPointType defines (montoya-api 2026.4).
    #[test]
    fn every_point_kind_has_its_montoya_type() {
        let montoya = [
            "PARAM_URL",
            "PARAM_BODY",
            "PARAM_COOKIE",
            "PARAM_XML",
            "PARAM_XML_ATTR",
            "PARAM_MULTIPART_ATTR",
            "PARAM_JSON",
            "PARAM_AMF",
            "HEADER",
            "PARAM_NAME_URL",
            "PARAM_NAME_BODY",
            "ENTIRE_BODY",
            "URL_PATH_FILENAME",
            "URL_PATH_FOLDER",
            "USER_PROVIDED",
            "EXTENSION_PROVIDED",
            "UNKNOWN",
        ];
        let cases = [
            (IpKind::Query, "PARAM_URL"),
            (IpKind::Body, "PARAM_BODY"),
            (
                IpKind::Multipart {
                    index: 0,
                    filename: None,
                },
                "PARAM_BODY",
            ),
            (
                IpKind::MultipartFilename { index: 0 },
                "PARAM_MULTIPART_ATTR",
            ),
            (IpKind::Cookie, "PARAM_COOKIE"),
            (IpKind::Header, "HEADER"),
            (IpKind::Json(vec!["a".into()]), "PARAM_JSON"),
            (IpKind::XmlParam { start: 0, end: 0 }, "PARAM_XML"),
            (IpKind::XmlTag { close: 0, end: 0 }, "PARAM_XML"),
            (IpKind::XmlAttr { start: 0, end: 0 }, "PARAM_XML_ATTR"),
            (IpKind::PathFolder(0), "URL_PATH_FOLDER"),
            (IpKind::PathFilename(0), "URL_PATH_FILENAME"),
            (IpKind::EntireBody, "ENTIRE_BODY"),
            (IpKind::ParamName(NameSite::Url), "PARAM_NAME_URL"),
            (IpKind::ParamName(NameSite::PhpPathInfo), "PARAM_NAME_URL"),
            (IpKind::ParamName(NameSite::Body), "PARAM_NAME_BODY"),
            (IpKind::ParamName(NameSite::Multipart), "PARAM_NAME_BODY"),
            (IpKind::Base64 { url: false }, "EXTENSION_PROVIDED"),
        ];
        for (kind, want) in cases {
            let got = kind.point_type().montoya_type();
            assert_eq!(got, want, "{kind:?}");
            assert!(montoya.contains(&got), "{got} is not a Montoya type");
        }
    }

    #[test]
    fn one_table_names_every_insertion_point_type() {
        let mut keys = std::collections::BTreeSet::new();
        let mut burp = std::collections::BTreeSet::new();
        for t in &INSERTION_TYPES {
            assert!(!t.key.is_empty());
            assert!(!t.label.is_empty());
            assert!(!t.burp.is_empty());
            assert!(keys.insert(t.key), "duplicate key {}", t.key);
            assert!(burp.insert(t.burp), "duplicate Burp key {}", t.burp);
        }
        assert_eq!(keys.len(), 8);
    }

    #[test]
    fn every_keyed_kind_resolves_to_its_table_entry() {
        let kinds = [
            IpKind::Query,
            IpKind::Body,
            IpKind::Json(vec!["a".into()]),
            IpKind::Multipart {
                index: 0,
                filename: None,
            },
            IpKind::XmlParam { start: 0, end: 1 },
            IpKind::XmlTag { close: 0, end: 1 },
            IpKind::XmlAttr { start: 0, end: 1 },
            IpKind::Cookie,
            IpKind::Header,
            IpKind::PathFolder(1),
            IpKind::PathFilename(1),
            IpKind::EntireBody,
            IpKind::ParamName(NameSite::Url),
        ];
        for kind in &kinds {
            let t = insertion_type(kind).expect("keyed kind");
            assert!(
                INSERTION_TYPES.iter().any(|x| std::ptr::eq(x, t)),
                "{kind:?} is not in the table"
            );
        }
        assert!(insertion_type(&IpKind::Base64 { url: false }).is_none());
    }
}
