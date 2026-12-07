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
                    .filter_map(|p| match Extractor::compile(&java_pattern(p)) {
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
pub enum Extractor {
    Re(regex::Regex),
    /// jquery's `="(V)",.{50,300}(.)\.fn=(\2)\.prototype=\{jquery:`: the
    /// head `="(V)",` as a regex; the tail (the gap, the one-character name
    /// repeated by the back-reference) checked in code.
    JqueryFn(regex::Regex),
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
    fn compile(p: &str) -> Option<Extractor> {
        if let Ok(r) = regex::Regex::new(p) {
            return Some(Extractor::Re(r));
        }
        if p == LODASH_LOOKBEHIND {
            // The version runs to the closing quote (its class has no `"`),
            // so the look-behind only constrains how it ends: a version
            // ending in d{1,2}.d{1,2}.d{1,2}. As one regex: an optional
            // version-class run that starts with a digit, then that ending.
            return regex::Regex::new(r#"="((?:[0-9][0-9.a-z_\\\\-]*)?[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2})"[\s\S]{1,300}__lodash_hash_undefined__"#).ok().map(Extractor::Re);
        }
        if p == JQUERY_BACKREF {
            return regex::Regex::new(r#"="([0-9][0-9.a-z_\\\\-]+)","#)
                .ok()
                .map(Extractor::JqueryFn);
        }
        None
    }

    /// The version (group 1) of the leftmost match, as Java's `find()`.
    fn version(&self, s: &str) -> Option<String> {
        match self {
            Extractor::Re(r) => r
                .captures(s)
                .and_then(|c| c.get(1))
                .map(|m| m.as_str().to_string()),
            Extractor::JqueryFn(head) => {
                // Each `="V",` in order (the version cannot contain `"`, so
                // V is fixed by where the match starts); the first with a
                // tail 50 to 300 characters on decides.
                head.captures_iter(s)
                    .find(|c| jquery_tail(&s[c.get(0).unwrap().end()..]))
                    .map(|c| c[1].to_string())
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
    let loaded = match webprobe_support::paths::retirejs_repository() {
        Ok(p) => Repository::load(&p),
        // No file: Burp ships the repository inside burpsuite.jar, where
        // the built-in scan configurations are read from too. The jar's
        // deadlinks.txt is not read, so no reference is marked dead.
        Err(missing) => match from_burp_jar() {
            Some(found) => found,
            None => Err(RepositoryError::NotFound(missing.to_string())),
        },
    }
    .map(Arc::new);
    if loaded.is_err() {
        tracing::warn!(target: "webprobe", event_code = "retirejs.load_failed", "RetireJS repository unavailable");
    }
    REPOSITORY.write().get_or_insert(loaded).clone()
}

/// `resources/RetireJS/retirejs_repository.json` of the burpsuite.jar the
/// resolver finds, parsed; None when there is no jar or no such entry.
fn from_burp_jar() -> Option<Result<Repository, RepositoryError>> {
    let jar = webprobe_support::paths::burp_jar()?;
    repository_in_jar(&jar)
}

/// Largest repository read from a jar (Burp's is about half a megabyte).
const MAX_JAR_REPOSITORY_BYTES: usize = 16 << 20;
const JAR_REPOSITORY: &str = "resources/RetireJS/retirejs_repository.json";

/// None when the jar has no repository entry (or there is no such jar). A
/// jar that cannot be read, an entry over the limit, text that is not
/// UTF-8 and a repository that does not parse are errors: the check must
/// not look "not configured" when the file is there and broken.
fn repository_in_jar(jar: &std::path::Path) -> Option<Result<Repository, RepositoryError>> {
    if !jar.is_file() {
        return None;
    }
    let at = || format!("{}!{JAR_REPOSITORY}", jar.display());
    let unreadable = |reason: String| RepositoryError::Unreadable { path: at(), reason };
    let bytes = match crate::scan_library::jar_entry(jar, JAR_REPOSITORY, MAX_JAR_REPOSITORY_BYTES)
    {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return None,
        Err(e) => return Some(Err(unreadable(e.to_string()))),
    };
    if bytes.len() > MAX_JAR_REPOSITORY_BYTES {
        return Some(Err(unreadable(format!(
            "larger than {MAX_JAR_REPOSITORY_BYTES} bytes"
        ))));
    }
    let json = match String::from_utf8(bytes) {
        Ok(json) => json,
        Err(_) => return Some(Err(unreadable("not UTF-8".to_string()))),
    };
    Some(
        Repository::parse(&json, BTreeSet::new()).map_err(|e| RepositoryError::InFile {
            path: at(),
            source: Box::new(e),
        }),
    )
}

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

#[cfg(test)]
mod tests {
    /// A jar (zip) with one stored entry, as small as the reader accepts.
    fn jar_with(name: &str, data: &[u8]) -> std::path::PathBuf {
        use std::io::Write;
        let (n, d) = (name.len() as u16, data.len() as u32);
        let mut z = Vec::new();
        z.extend_from_slice(b"PK\x03\x04");
        z.extend_from_slice(&[0u8; 22]);
        z.extend_from_slice(&n.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(name.as_bytes());
        z.extend_from_slice(data);
        let cd_off = z.len() as u32;
        let mut cd = Vec::new();
        cd.extend_from_slice(b"PK\x01\x02");
        cd.extend_from_slice(&[0u8; 16]); // versions, flags, method 0 (stored), time, date, crc
        cd.extend_from_slice(&d.to_le_bytes());
        cd.extend_from_slice(&d.to_le_bytes());
        cd.extend_from_slice(&n.to_le_bytes());
        cd.extend_from_slice(&[0u8; 12]); // extra, comment, disk, attributes
        cd.extend_from_slice(&0u32.to_le_bytes()); // local header offset
        cd.extend_from_slice(name.as_bytes());
        z.extend_from_slice(&cd);
        z.extend_from_slice(b"PK\x05\x06");
        z.extend_from_slice(&[0u8; 8]);
        z.extend_from_slice(&(cd.len() as u32).to_le_bytes());
        z.extend_from_slice(&cd_off.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        let path = std::env::temp_dir().join(format!(
            "webprobe-retire-{}-{}.jar",
            std::process::id(),
            webprobe_support::util::rnd_id(8)
        ));
        std::fs::File::create(&path).unwrap().write_all(&z).unwrap();
        path
    }

    /// Burp ships the repository inside burpsuite.jar: it is read from
    /// there when no file is configured.
    #[test]
    fn the_repository_is_read_from_a_burp_jar() {
        let entry = "resources/RetireJS/retirejs_repository.json";
        let good = jar_with(entry, b"{}");
        assert!(matches!(repository_in_jar(&good), Some(Ok(_))));
        let bad = jar_with(entry, b"not json");
        match repository_in_jar(&bad) {
            Some(Err(RepositoryError::InFile { path, .. })) => {
                assert!(path.ends_with(entry), "{path}")
            }
            other => panic!("expected InFile, got {:?}", other.map(|r| r.is_ok())),
        }
        let other = jar_with("resources/Other/x.json", b"{}");
        assert!(repository_in_jar(&other).is_none());
        // A file that is there and broken is an error, not "not configured".
        let not_utf8 = jar_with(entry, b"{\"a\": \"\xff\"}");
        assert!(matches!(
            repository_in_jar(&not_utf8),
            Some(Err(RepositoryError::Unreadable { .. }))
        ));
        let not_a_zip = std::env::temp_dir().join(format!(
            "webprobe-retire-{}-{}.jar",
            std::process::id(),
            webprobe_support::util::rnd_id(8)
        ));
        std::fs::write(&not_a_zip, b"this is not a zip archive at all").unwrap();
        assert!(matches!(
            repository_in_jar(&not_a_zip),
            Some(Err(RepositoryError::Unreadable { .. }))
        ));
        let _ = std::fs::remove_file(not_utf8);
        let _ = std::fs::remove_file(not_a_zip);
        for made in [good, bad, other] {
            let _ = std::fs::remove_file(made);
        }
        assert!(repository_in_jar(std::path::Path::new("/nonexistent/burpsuite.jar")).is_none());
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
        let jq = Extractor::compile(JQUERY_BACKREF).unwrap();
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
        let lo = Extractor::compile(LODASH_LOOKBEHIND).unwrap();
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
            Extractor::compile(r"(?<=x)y").is_none(),
            "other look-around stays unsupported"
        );
    }

    /// #34: the repository's failures are typed, and read as they always did.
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
