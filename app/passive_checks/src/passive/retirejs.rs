// Vulnerable JavaScript dependency (R-04): a port of Burp's retire.js
// check (burp.Zply, matching burp.Zmwd, repository burp.Zc_o, versions
// burp.Zp_1, issue burp.Zujw, text burp.Zcu3). The repository itself is
// not part of WebProbe: `paths::retirejs_repository` finds Burp's
// `RetireJS/retirejs_repository.json` or a retire.js `jsrepository.json`.

use super::passive_checks::PassiveCtx;
use super::*;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use webprobe_support::sync::RwLock;

/// burp.Zujw.ZC (VULNERABLE_JAVASCRIPT_DEPENDENCY): Tentative, Low (Zrh
/// bytes 1 / 2).
pub const CH_VULNERABLE_JS: CheckDef = CheckDef {
    id: "passive.vulnerable-js-dependency",
    name: "Vulnerable JavaScript dependency",
    sev: "low",
    confidence: "Tentative",
};

/// One `vulnerabilities[]` entry (burp.Zxpi).
pub struct Vuln {
    at_or_above: Option<String>,
    below: Option<String>,
    info: Vec<String>,
    identifiers: BTreeMap<String, Vec<String>>,
}

/// One library (burp.Zcmc) with its compiled extractors.
pub struct Library {
    name: String,
    uri: Vec<Extractor>,
    filename: Vec<Extractor>,
    filecontent: Vec<Extractor>,
    vulns: Vec<Vuln>,
}

pub struct Repository {
    libs: Vec<Library>,
    /// Links Burp knows to be dead (`RetireJS/deadlinks.txt` next to the
    /// repository, when present).
    dead: BTreeSet<String>,
    /// Extractors Java accepts but the `regex` crate does not (look-around,
    /// back-references): "library kind: pattern".
    pub skipped: Vec<String>,
}

/// burp.Zcv2.ZE: the `§§version§§` placeholder, `{}` and newlines.
fn java_pattern(p: &str) -> String {
    let mut p = p.replace("§§version§§", r"[0-9][0-9.a-z_\\\\-]+");
    if p.contains('{') {
        p = p.replace("{}", r"\{\}");
    }
    p.replace('\n', r"\n")
}

fn strings(v: &serde_json::Value) -> Vec<String> {
    match v {
        serde_json::Value::Array(a) => a
            .iter()
            .map(|x| {
                x.as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| x.to_string())
            })
            .collect(),
        serde_json::Value::String(s) => vec![s.clone()],
        _ => Vec::new(),
    }
}

/// Why the retire.js repository is not available. The text is what the
/// Settings check list shows.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RepositoryError {
    /// No repository file was found (the resolver's account of where it
    /// looked).
    #[error("{0}")]
    NotFound(String),
    /// The file could not be read.
    #[error("{path}: {reason}")]
    Unreadable { path: String, reason: String },
    /// The file is not JSON.
    #[error("Unable to parse JSON: {0}")]
    NotJson(String),
    /// The JSON is not an object of libraries.
    #[error("Unable to parse JSON: not an object")]
    NotAnObject,
    /// A library has no extractors (burp.Zc_o.Zf makes that invalid).
    #[error("No extractors found in library {0}: each library should have at least one extractor")]
    NoExtractors(String),
    /// Any of the above, for the file at `path`.
    #[error("{path}: {source}")]
    InFile {
        path: String,
        #[source]
        source: Box<RepositoryError>,
    },
}

impl Repository {
    /// burp.Zc_o.Zf: libraries without vulnerabilities are left out; a
    /// library without extractors makes the repository invalid.
    pub fn parse(json: &str, dead: BTreeSet<String>) -> Result<Self, RepositoryError> {
        Self::parse_as(json, dead, false)
    }

    /// [`Self::parse`], with the patterns compiled for Unicode when
    /// `unicode`: as they were before #2034, to compare the two.
    fn parse_as(
        json: &str,
        dead: BTreeSet<String>,
        unicode: bool,
    ) -> Result<Self, RepositoryError> {
        let root: serde_json::Value =
            serde_json::from_str(json).map_err(|e| RepositoryError::NotJson(e.to_string()))?;
        let obj = root.as_object().ok_or(RepositoryError::NotAnObject)?;
        let mut libs = Vec::new();
        let mut skipped = Vec::new();
        for (name, lib) in obj {
            let Some(vulns) = lib
                .get("vulnerabilities")
                .and_then(|v| v.as_array())
                .filter(|v| !v.is_empty())
            else {
                continue;
            };
            let vulns = vulns
                .iter()
                .map(|v| Vuln {
                    at_or_above: v
                        .get("atOrAbove")
                        .and_then(|x| x.as_str())
                        .map(str::to_string),
                    below: v.get("below").and_then(|x| x.as_str()).map(str::to_string),
                    info: v.get("info").map(strings).unwrap_or_default(),
                    identifiers: v
                        .get("identifiers")
                        .and_then(|x| x.as_object())
                        .map(|m| m.iter().map(|(k, x)| (k.clone(), strings(x))).collect())
                        .unwrap_or_default(),
                })
                .collect();
            let ex = lib
                .get("extractors")
                .and_then(|x| x.as_object())
                .ok_or_else(|| RepositoryError::NoExtractors(name.clone()))?;
            let mut compiled = |kind: &str| -> Vec<Extractor> {
                ex.get(kind)
                    .map(strings)
                    .unwrap_or_default()
                    .iter()
                    .filter_map(|p| match Extractor::compile(&java_pattern(p), unicode) {
                        Some(r) => Some(r),
                        None => {
                            skipped.push(format!("{name} {kind}: {p}"));
                            None
                        }
                    })
                    .collect()
            };
            let (uri, filename, filecontent) = (
                compiled("uri"),
                compiled("filename"),
                compiled("filecontent"),
            );
            libs.push(Library {
                name: name.clone(),
                uri,
                filename,
                filecontent,
                vulns,
            });
        }
        Ok(Repository {
            libs,
            dead,
            skipped,
        })
    }

    pub fn load(path: &std::path::Path) -> Result<Self, RepositoryError> {
        let json = webprobe_support::util::read_text_file_capped(
            path,
            webprobe_support::util::MAX_TEXT_FILE_BYTES,
        )
        .map_err(|e| RepositoryError::Unreadable {
            path: path.display().to_string(),
            reason: e.to_string(),
        })?;
        let dead = path
            .parent()
            .map(|d| d.join("deadlinks.txt"))
            .and_then(|f| {
                webprobe_support::util::read_text_file_capped(
                    &f,
                    webprobe_support::util::MAX_TEXT_FILE_BYTES,
                )
                .ok()
            })
            .map(|s| s.lines().map(str::to_string).collect())
            .unwrap_or_default();
        Self::parse(&json, dead).map_err(|e| RepositoryError::InFile {
            path: path.display().to_string(),
            source: Box::new(e),
        })
    }
}

/// An extractor: a regex, or one of the two repository patterns Java runs
/// and the `regex` crate cannot (look-behind, back-reference), rewritten so
/// they accept exactly the same strings and yield the same version.
///
/// The patterns are compiled for bytes, without Unicode (#2034). Java, which
/// Burp runs them on, has ASCII `\d`, `\w` and `\s` too, and the versions
/// and markers they look for are ASCII. Compiled for Unicode, each step of a
/// long gap (`.{0,8000}`) is a state for every UTF-8 sequence, and the
/// repository held 48 MB; it holds 10 MB. What differs: a gap counts bytes,
/// so one over text that is not ASCII is that much shorter.
pub enum Extractor {
    Re(regex::bytes::Regex),
    /// jquery's `="(V)",.{50,300}(.)\.fn=(\2)\.prototype=\{jquery:`: the
    /// head `="(V)",` as a regex; the tail (the gap, the one-character name
    /// repeated by the back-reference) checked in code.
    JqueryFn(regex::bytes::Regex),
}

/// `p` compiled, for bytes or (to compare the two in a test) for Unicode.
fn regex(p: &str, unicode: bool) -> Option<regex::bytes::Regex> {
    (regex::bytes::RegexBuilder::new(p).unicode(unicode).build()).ok()
}

/// The two Java patterns (after `java_pattern`) that need a rewrite.
const JQUERY_BACKREF: &str =
    r#"="([0-9][0-9.a-z_\\\\-]+)",.{50,300}(.)\.fn=(\2)\.prototype=\{jquery:"#;
const LODASH_LOOKBEHIND: &str = r#"="([0-9][0-9.a-z_\\\\-]+)(?<=[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2})"[\s\S]{1,300}__lodash_hash_undefined__"#;

/// Java's `.`: anything but a line terminator.
fn java_dot(c: char) -> bool {
    !matches!(c, '\n' | '\r' | '\u{85}' | '\u{2028}' | '\u{2029}')
}

impl Extractor {
    fn compile(p: &str, unicode: bool) -> Option<Extractor> {
        if let Some(r) = regex(p, unicode) {
            return Some(Extractor::Re(r));
        }
        if p == LODASH_LOOKBEHIND {
            // The version runs to the closing quote (its class has no `"`),
            // so the look-behind only constrains how it ends: a version
            // ending in d{1,2}.d{1,2}.d{1,2}. As one regex: an optional
            // version-class run that starts with a digit, then that ending.
            return regex(r#"="((?:[0-9][0-9.a-z_\\\\-]*)?[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2})"[\s\S]{1,300}__lodash_hash_undefined__"#, unicode).map(Extractor::Re);
        }
        if p == JQUERY_BACKREF {
            return regex(r#"="([0-9][0-9.a-z_\\\\-]+)","#, unicode).map(Extractor::JqueryFn);
        }
        None
    }

    /// The version (group 1) of the leftmost match, as Java's `find()`.
    fn version(&self, s: &str) -> Option<String> {
        match self {
            Extractor::Re(r) => r
                .captures(s.as_bytes())
                .and_then(|c| c.get(1))
                .map(|m| String::from_utf8_lossy(m.as_bytes()).into_owned()),
            Extractor::JqueryFn(head) => {
                // Each `="V",` in order (the version cannot contain `"`, so
                // V is fixed by where the match starts); the first with a
                // tail 50 to 300 characters on decides.
                // The head ends with a comma, so the tail starts a character.
                head.captures_iter(s.as_bytes())
                    .find(|c| jquery_tail(&s[c.get(0).unwrap().end()..]))
                    .map(|c| String::from_utf8_lossy(&c[1]).into_owned())
            }
        }
    }
}

/// `.{50,300}(.)\.fn=(\2)\.prototype=\{jquery:` at the start of `rest`:
/// 50 to 300 non-line-terminator characters, then a character c (not a
/// line terminator), `.fn=`, the same c, `.prototype={jquery:`.
fn jquery_tail(rest: &str) -> bool {
    let chars: Vec<(usize, char)> = rest.char_indices().take(301).collect();
    for (gap, &(at, c)) in chars.iter().enumerate() {
        // c is the candidate name; if this one fails it joins the gap, so
        // either way it must not be a line terminator.
        if !java_dot(c) {
            return false;
        }
        if gap >= 50
            && let Some(t) = rest[at + c.len_utf8()..].strip_prefix(".fn=")
            && t.starts_with(c)
            && t[c.len_utf8()..].starts_with(".prototype={jquery:")
        {
            return true;
        }
    }
    false
}

static REPOSITORY: RwLock<Option<Result<Arc<Repository>, RepositoryError>>> = RwLock::new(None);

/// The repository, loaded once through the resource resolver. The error
/// says what is missing (or what is wrong with the file).
pub fn repository() -> Result<Arc<Repository>, RepositoryError> {
    if let Some(r) = REPOSITORY.read().as_ref() {
        return r.clone();
    }
    // One loader at a time: parsing compiles several hundred regexes, and
    // every connection that finds the slot empty at start-up would
    // otherwise do that work (and hold that memory) at once.
    static LOADING: webprobe_support::sync::Mutex<()> = webprobe_support::sync::Mutex::new(());
    let _loading = LOADING.lock();
    if let Some(r) = REPOSITORY.read().as_ref() {
        return r.clone();
    }
    let loaded = match webprobe_support::paths::retirejs_repository() {
        Ok(p) => Repository::load(&p),
        // No file: the repository compiled into WebProbe (retire.js,
        // Apache-2.0; see engine/data/retirejs/README.md).
        Err(_) => Repository::parse(EMBEDDED_REPOSITORY, BTreeSet::new()),
    }
    .map(Arc::new);
    if loaded.is_err() {
        tracing::warn!(target: "webprobe", event_code = "retirejs.load_failed", "RetireJS repository unavailable");
    }
    REPOSITORY.write().get_or_insert(loaded).clone()
}

/// The retire.js project's `jsrepository.json`, embedded (Apache-2.0).
const EMBEDDED_REPOSITORY: &str = include_str!("../../data/retirejs/jsrepository.json");

#[cfg(test)]
pub fn set_repository(r: Repository) {
    *REPOSITORY.write() = Some(Ok(Arc::new(r)));
}

/// burp.Zp_1.Z_: `a` is below `b`, comparing the numeric parts of `b`
/// (split on `.` and `-`; `*` matches anything; non-numbers count as 0).
fn below(a: &str, b: &str) -> bool {
    let pa: Vec<&str> = a.split(['.', '-']).collect();
    let pb: Vec<&str> = b.split(['.', '-']).collect();
    let num = |p: &[&str], i: usize| p.get(i).and_then(|s| s.parse::<i32>().ok()).unwrap_or(0);
    for i in 0..pb.len() {
        if pb[i] == "*" {
            continue;
        }
        let (x, y) = (num(&pa, i), num(&pb, i));
        if x != y {
            return x < y;
        }
    }
    false
}

/// burp.Zmwd.Zr: the library's vulnerabilities that cover `version`
/// (below `below`, at or above `atOrAbove`).
fn vulnerable<'a>(lib: &'a Library, version: &str) -> Vec<&'a Vuln> {
    lib.vulns
        .iter()
        .filter(|v| {
            v.below.as_deref().is_none_or(|b| below(version, b))
                && v.at_or_above.as_deref().is_none_or(|a| !below(version, a))
        })
        .collect()
}

fn version_of(r: &Extractor, s: &str) -> Option<String> {
    r.version(s)
}

/// A library found at a version that has known vulnerabilities.
#[derive(Clone, PartialEq)]
struct Hit {
    lib: usize,
    version: String,
}

/// burp.Zmwd.ZQ / Zr (uri, filename extractors): per library, the first
/// pattern that yields a version decides.
fn by_name(repo: &Repository, s: &str, which: fn(&Library) -> &Vec<Extractor>) -> Vec<Hit> {
    let mut out = Vec::new();
    for (i, lib) in repo.libs.iter().enumerate() {
        if let Some(version) = which(lib).iter().find_map(|r| version_of(r, s))
            && !vulnerable(lib, &version).is_empty()
        {
            out.push(Hit { lib: i, version });
        }
    }
    out
}

/// burp.Zply.Zy: the part after the last `/`.
fn file_name(url: &str) -> &str {
    url.rsplit_once('/').map_or(url, |(_, name)| name)
}

/// burp.Zply.Zf / ZX: the URL extractors, else the file-name ones.
fn by_url(repo: &Repository, url: &str) -> Vec<Hit> {
    let hits = by_name(repo, url, |l| &l.uri);
    if hits.is_empty() {
        by_name(repo, file_name(url), |l| &l.filename)
    } else {
        hits
    }
}

/// burp.Zmwd.ZU: per library, the first content pattern that yields a
/// version decides; a version without vulnerabilities ends that library.
fn by_content(repo: &Repository, body: &str) -> Vec<Hit> {
    let mut out = Vec::new();
    for (i, lib) in repo.libs.iter().enumerate() {
        if let Some(version) = lib.filecontent.iter().find_map(|r| version_of(r, body))
            && !vulnerable(lib, &version).is_empty()
        {
            out.push(Hit { lib: i, version });
        }
    }
    out
}

/// burp.Zcu3.ZH: the summary, if the vulnerability has that key.
fn summary(v: &Vuln, t: &mut String, prefix: bool) -> bool {
    let Some(s) = v.identifiers.get("summary") else {
        return false;
    };
    if !s.is_empty() {
        t.push_str(if prefix { ": " } else { "" });
        t.push_str(&s.join(", "));
        t.push_str("<br/>\n");
    }
    true
}

/// burp.Zcu3.Zd: the detail text for the libraries found.
fn detail(repo: &Repository, hits: &[Hit]) -> String {
    let mut t = String::new();
    for (n, h) in hits.iter().enumerate() {
        let lib = &repo.libs[h.lib];
        let vulns = vulnerable(lib, &h.version);
        let noun = if vulns.len() > 1 {
            "vulnerabilities"
        } else {
            "vulnerability"
        };
        t.push_str(&format!("<p>We{} detected <strong>{}</strong> version <strong>{}</strong>, which has the following {noun}:</p>\n<ul>\n", if n == 0 { "" } else { " also" }, lib.name, h.version));
        for v in vulns {
            t.push_str("<li>\n");
            if let Some(cves) = v.identifiers.get("CVE") {
                t.push_str(
                    &cves
                        .iter()
                        .map(|c| format!("<a href='https://nvd.nist.gov/vuln/detail/{c}'>{c}</a>"))
                        .collect::<Vec<_>>()
                        .join(", "),
                );
                summary(v, &mut t, true);
            } else {
                let has_summary = summary(v, &mut t, false);
                if !v.info.is_empty() {
                    let live: Vec<&String> =
                        v.info.iter().filter(|u| !repo.dead.contains(*u)).collect();
                    let links: Vec<&String> = if live.is_empty() {
                        t.push_str(if has_summary {
                            "All "
                        } else {
                            "Vulnerability found, all "
                        });
                        t.push_str("provided links appear to be broken but have been provided for reference:<br/>");
                        v.info.iter().collect()
                    } else {
                        if !has_summary {
                            t.push_str("Vulnerability with no summary found:<br/>");
                        }
                        live
                    };
                    t.push_str(
                        &links
                            .iter()
                            .map(|u| format!("<a href='{u}'>{u}</a><br/>"))
                            .collect::<Vec<_>>()
                            .join("\n"),
                    );
                    t.push('\n');
                }
            }
            t.push_str("</li>\n");
        }
        t.push_str("</ul><br/>\n");
    }
    let head = if hits.len() == 1 {
        "<p>We observed a vulnerable JavaScript library.</p>\n".to_string()
    } else {
        format!(
            "<p>We observed {} vulnerable JavaScript libraries.</p>\n",
            hits.len()
        )
    };
    head + &t
}

/// The `src` of every `<script>` tag, first occurrence of each.
fn script_srcs(text: &str, low: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while let Some(o) = low[i..].find("<script") {
        let s = i + o;
        let e = low[s..].find('>').map(|x| s + x + 1).unwrap_or(low.len());
        if let Some(src) = super::passive_checks::attr(&low[s..e], &text[s..e], "src")
            && !out.contains(&src)
        {
            out.push(src);
        }
        i = e;
    }
    out
}

/// The libraries one exchange shows (burp.Zply.ZT): a script (path ends
/// in `.js` or a JavaScript content type) by its URL, else by its content;
/// an HTML page by the `src` of its script tags.
fn scan(repo: &Repository, cx: &PassiveCtx) -> Vec<Hit> {
    let ct = cx.ct.to_ascii_lowercase();
    let mut hits: Vec<Hit> = Vec::new();
    if cx.e.path.ends_with(".js") || ct.contains("javascript") || ct.contains("ecmascript") {
        hits = by_url(repo, &super::passive_checks::page_url(cx.e));
        if hits.is_empty() {
            let head = cx.p.head_len.min(cx.resp.len());
            let body = &cx.resp[head..cx.resp.len().min(head + 1_000_000)];
            hits = by_content(repo, &String::from_utf8_lossy(body));
        }
    } else if cx.e.path.ends_with(".html") || cx.e.path.ends_with(".htm") || cx.html {
        for src in script_srcs(&cx.text, &cx.low) {
            if let Some(h) = by_url(repo, &src).into_iter().next()
                && !hits.contains(&h)
            {
                hits.push(h);
            }
        }
    }
    hits.dedup();
    hits
}

/// Vulnerable JavaScript dependency: one issue per library and version
/// (burp.Zujw.ZC, PERVASIVE_ISSUE_IDENTIFIER = Zc2l.ZF), text burp.Zcu3.ZR.
pub fn run(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    let Ok(repo) = repository() else { return };
    run_with(&repo, cx, v);
}

pub fn run_with(repo: &Repository, cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    for h in scan(repo, cx) {
        let mut i = mk_check(
            CH_VULNERABLE_JS,
            cx.e,
            detail(repo, std::slice::from_ref(&h)),
        );
        // burp.Zc2l.ZF: library, the 🧀 separator, version.
        i.ident = format!("{}\u{1f9c0}{}", repo.libs[h.lib].name, h.version);
        v.push(i);
    }
}

#[cfg(test)]
impl Repository {
    pub fn libs_len(&self) -> usize {
        self.libs.len()
    }
}

/// What a check needs and lacks, for the Settings check list: the
/// vulnerable-dependency check without a retire.js repository says so.
pub(super) fn check_note(id: &str) -> Option<String> {
    if id != CH_VULNERABLE_JS.id {
        return None;
    }
    match repository() {
        Err(e) => Some(e.to_string()),
        Ok(r) if !r.skipped.is_empty() => Some(format!(
            "{} retire.js extractor(s) use regex features WebProbe does not support (look-around, back-references) and are skipped: {}",
            r.skipped.len(),
            r.skipped.join("; ")
        )),
        Ok(_) => None,
    }
}

#[cfg(test)]
mod tests {
    /// The embedded repository parses and knows jQuery.
    #[test]
    fn the_embedded_repository_parses() {
        let r = Repository::parse(EMBEDDED_REPOSITORY, BTreeSet::new()).unwrap();
        assert!(r.libs.len() > 50, "{}", r.libs.len());
        assert!(r.libs.iter().any(|l| l.name == "jquery"));
    }

    use super::*;

    #[test]
    fn version_order_follows_burp() {
        assert!(below("1.2.3", "1.3"));
        assert!(!below("1.3", "1.3.0"));
        assert!(below("1.12.0-beta", "1.12.1"));
        assert!(!below("2.0.0", "1.*.9"));
        assert!(below("1.5", "1.*.9"));
        assert!(!below("1.2.3", "1.2.3"));
        assert_eq!(file_name("/a/b/jquery-1.2.js"), "jquery-1.2.js");
        assert_eq!(file_name("jquery-1.2.js"), "jquery-1.2.js");
        assert_eq!(file_name("é"), "é");
        assert_eq!(file_name(""), "");
        assert_eq!(
            java_pattern("x-(§§version§§)\\.js{}"),
            r"x-([0-9][0-9.a-z_\\\\-]+)\.js\{\}"
        );
    }

    /// The two rewritten extractors give what Java gives for the same
    /// inputs (Java's results, from `Pattern.compile(...).matcher(s).find()`
    /// on the original patterns, are the expected values below).
    #[test]
    fn rewritten_extractors_match_java() {
        let jq = Extractor::compile(JQUERY_BACKREF, false).unwrap();
        let pad = "x".repeat(60);
        let cases = [
            (
                format!(
                    "/*! jQuery v1.8.3 */(function(e,t){{var n=\"1.8.3\",{pad}e.fn=e.prototype={{jquery:n}}"
                ),
                Some("1.8.3"),
            ),
            (
                format!("var n=\"1.8.3\",{pad}x.fn=y.prototype={{jquery:n}}"),
                None,
            ),
            (
                format!(
                    "var n=\"1.8.3\",{}e.fn=e.prototype={{jquery:n}}",
                    "x".repeat(10)
                ),
                None,
            ),
            (
                format!(
                    "var n=\"1.8.3\",{}e.fn=e.prototype={{jquery:n}}",
                    "x".repeat(400)
                ),
                None,
            ),
            (
                format!(
                    "var n=\"1.8.3\",{}\n{}e.fn=e.prototype={{jquery:n}}",
                    "x".repeat(30),
                    "x".repeat(30)
                ),
                None,
            ),
            (
                format!(
                    "a=\"9.9\",b q=\"2.1.4\",{pad}x.fn=y.prototype={{jquery:1}};{pad}Q.fn=Q.prototype={{jquery:2}}"
                ),
                Some("9.9"),
            ),
            (
                format!(
                    "var n=\"3.6.0\",{}\re.fn=e.prototype={{jquery:n}}",
                    "x".repeat(55)
                ),
                None,
            ),
        ];
        for (s, want) in &cases {
            assert_eq!(jq.version(s).as_deref(), *want, "{s}");
        }
        let lo = Extractor::compile(LODASH_LOOKBEHIND, false).unwrap();
        let cases = [
            (
                ";var e=\"4.17.21\",n=\"__lodash_hash_undefined__\"".to_string(),
                Some("4.17.21"),
            ),
            (
                ";var e=\"4.17.210\",n=\"__lodash_hash_undefined__\"".to_string(),
                None,
            ),
            (
                ";var e=\"1.2\",n=\"__lodash_hash_undefined__\"".to_string(),
                None,
            ),
            (
                ";var e=\"3.10.1-rc.1.2.3\",n=\"__lodash_hash_undefined__\"".to_string(),
                Some("3.10.1-rc.1.2.3"),
            ),
            (
                format!("x=\"5.0.0\";{}__lodash_hash_undefined__", "y".repeat(400)),
                None,
            ),
            (
                "x=\"1.0.0-x\"; z=\"2.4.6\"\n__lodash_hash_undefined__".to_string(),
                Some("2.4.6"),
            ),
        ];
        for (s, want) in &cases {
            assert_eq!(lo.version(s).as_deref(), *want, "{s}");
        }
        assert!(
            Extractor::compile(r"(?<=x)y", false).is_none(),
            "other look-around stays unsupported"
        );
    }

    /// #34: the repository's failures are typed, and read as they always did.
    /// #2034: every pattern compiles for bytes as it did for Unicode, and
    /// both find the same library and version in what a page loads.
    #[test]
    fn byte_patterns_find_what_the_unicode_ones_found() {
        let bytes = Repository::parse(EMBEDDED_REPOSITORY, BTreeSet::new()).unwrap();
        let unicode = Repository::parse_as(EMBEDDED_REPOSITORY, BTreeSet::new(), true).unwrap();
        assert_eq!(bytes.skipped, unicode.skipped);
        let count = |r: &Repository| -> usize {
            let lists =
                (r.libs.iter()).map(|l| l.uri.len() + l.filename.len() + l.filecontent.len());
            lists.sum()
        };
        assert_eq!(count(&bytes), count(&unicode));
        let urls = [
            "https://cdn.example/ajax/libs/jquery/1.8.3/jquery.min.js",
            "https://cdn.example/js/jquery-3.4.1.min.js",
            "https://cdn.example/angular.js/1.5.0/angular.min.js",
            "https://cdn.example/bootstrap/3.3.7/js/bootstrap.min.js",
            "https://cdn.example/ünïcödé/lodash.js/4.17.4/lodash.min.js",
            "https://cdn.example/app.js",
        ];
        for url in urls {
            assert!(by_url(&bytes, url) == by_url(&unicode, url), "{url}");
        }
        assert!(!by_url(&bytes, urls[0]).is_empty(), "jQuery 1.8.3 is found");
        let bodies = [
            "/*! jQuery v1.12.4 | (c) jQuery Foundation | jquery.org/license */".to_string(),
            "/**\n * @license AngularJS v1.5.0\n * (c) 2010-2016 Google, Inc.\n */".to_string(),
            "/*!\n * Bootstrap v3.3.7 (http://getbootstrap.com)\n * Copyright ünïcödé\n */"
                .to_string(),
            format!(
                "/* ©™ */ var VERSION=\"4.17.4\"{}__lodash_hash_undefined__",
                "é".repeat(20)
            ),
            "//! moment.js\n//! version : 2.10.6\n//! authors : Tim Wood, Iskren Chernev"
                .to_string(),
            "/* nothing known */ console.log('日本語');".to_string(),
        ];
        for body in &bodies {
            assert!(
                by_content(&bytes, body) == by_content(&unicode, body),
                "{body}"
            );
        }
        assert!(
            !by_content(&bytes, &bodies[0]).is_empty(),
            "jQuery 1.12.4 is found"
        );
    }

    /// The one thing that differs: a gap counts bytes. Text that is not
    /// ASCII makes a gap shorter by what its characters take beyond one
    /// byte each.
    #[test]
    fn a_gap_counts_bytes() {
        let bytes = Extractor::compile(r#"v="([0-9.]+)".{1,300}END"#, false).unwrap();
        let unicode = Extractor::compile(r#"v="([0-9.]+)".{1,300}END"#, true).unwrap();
        let ascii = format!("v=\"1.2.3\"{}END", "e".repeat(300));
        assert_eq!(bytes.version(&ascii).as_deref(), Some("1.2.3"));
        assert_eq!(unicode.version(&ascii).as_deref(), Some("1.2.3"));
        // 200 characters of two bytes each: within the gap for one, past it
        // for the other.
        let accented = format!("v=\"1.2.3\"{}END", "é".repeat(200));
        assert_eq!(unicode.version(&accented).as_deref(), Some("1.2.3"));
        assert_eq!(bytes.version(&accented), None);
    }

    /// #2034, run by hand over real library files: both ways of compiling
    /// find the same libraries and versions, by URL and by content.
    ///
    ///     WEBPROBE_RETIRE_CORPUS=DIR cargo test --release -p webprobe-passive-checks \
    ///         --lib retire_corpus -- --ignored --nocapture
    ///
    /// DIR holds one directory for each `package@version`, with its files.
    #[test]
    #[ignore = "a comparison over files that are not in the repository"]
    fn retire_corpus_gives_the_same_results_both_ways() {
        let dir = std::env::var("WEBPROBE_RETIRE_CORPUS").expect("WEBPROBE_RETIRE_CORPUS");
        let bytes = Repository::parse(EMBEDDED_REPOSITORY, BTreeSet::new()).unwrap();
        let unicode = Repository::parse_as(EMBEDDED_REPOSITORY, BTreeSet::new(), true).unwrap();
        let (mut files, mut not_ascii, mut size) = (0usize, 0usize, 0usize);
        let (mut by_urls, mut by_contents, mut differ) = (0usize, 0usize, Vec::new());
        let mut took = [std::time::Duration::ZERO; 2];
        let mut packages: Vec<_> = std::fs::read_dir(&dir).unwrap().flatten().collect();
        packages.sort_by_key(|entry| entry.file_name());
        for package in packages {
            let name = package.file_name().to_string_lossy().into_owned();
            let (library, version) = name.rsplit_once('@').unwrap_or((&name, ""));
            for file in std::fs::read_dir(package.path()).unwrap().flatten() {
                let raw = std::fs::read(file.path()).unwrap();
                let body = String::from_utf8_lossy(&raw[..raw.len().min(1_000_000)]);
                let file = file.file_name().to_string_lossy().replace("__", "/");
                let url = format!("https://cdn.example/{library}/{version}/{file}");
                files += 1;
                size += body.len();
                not_ascii += usize::from(!body.is_ascii());
                let mut found = [(Vec::new(), Vec::new()), (Vec::new(), Vec::new())];
                for (at, repo) in [&bytes, &unicode].into_iter().enumerate() {
                    let start = std::time::Instant::now();
                    found[at] = (by_url(repo, &url), by_content(repo, &body));
                    took[at] += start.elapsed();
                }
                by_urls += usize::from(!found[0].0.is_empty());
                by_contents += usize::from(!found[0].1.is_empty());
                if found[0] != found[1] {
                    differ.push(url);
                }
            }
        }
        println!(
            "{files} files ({} MB, {not_ascii} with text that is not ASCII): a vulnerable \
             library by URL in {by_urls}, by content in {by_contents}; {} differ",
            size >> 20,
            differ.len()
        );
        println!(
            "as byte patterns {:?}, as Unicode patterns {:?}",
            took[0], took[1]
        );
        assert!(files > 0 && differ.is_empty(), "{differ:#?}");
    }

    #[test]
    fn repository_errors_are_typed_and_keep_their_messages() {
        let parse = |json: &str| Repository::parse(json, BTreeSet::new()).err();
        let not_json = parse("{").expect("not JSON");
        assert!(matches!(not_json, RepositoryError::NotJson(_)));
        assert!(not_json.to_string().starts_with("Unable to parse JSON: "));
        assert_eq!(parse("[]"), Some(RepositoryError::NotAnObject));
        assert_eq!(
            parse("[]").unwrap().to_string(),
            "Unable to parse JSON: not an object"
        );
        let none = parse(r#"{"lib": {"vulnerabilities": [{"below": "1"}]}}"#);
        assert_eq!(none, Some(RepositoryError::NoExtractors("lib".into())));
        assert_eq!(
            none.unwrap().to_string(),
            "No extractors found in library lib: each library should have at least one extractor"
        );
        // A file: the path leads, and the cause stays reachable.
        let missing = std::env::temp_dir().join("webprobe-no-such-retirejs.json");
        let error = Repository::load(&missing).err().expect("no file");
        assert!(
            matches!(error, RepositoryError::Unreadable { .. }),
            "{error:?}"
        );
        assert!(
            error
                .to_string()
                .starts_with(&format!("{}: ", missing.display())),
            "{error}"
        );
        let dir = std::env::temp_dir().join(format!("wp-retire-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let bad = dir.join("repo.json");
        std::fs::write(&bad, "[]").unwrap();
        let error = Repository::load(&bad).err().expect("not an object");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            matches!(&error, RepositoryError::InFile { source, .. } if **source == RepositoryError::NotAnObject)
        );
        assert_eq!(
            error.to_string(),
            format!("{}: Unable to parse JSON: not an object", bad.display())
        );
        assert!(std::error::Error::source(&error).is_some());
    }
}
