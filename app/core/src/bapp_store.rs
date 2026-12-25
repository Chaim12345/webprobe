//! The online BApp Store (Extensions > BApp Store), as Burp has it: the full
//! list from PortSwigger's store, searchable, with Install.
//!
//! ROADMAP-DECISIONS-2026-12-09 ("BApp Store: fetch the online store, as Burp
//! does") replaces #1005's local-only catalogue. The list is fetched only
//! when the user opens the tab or presses Refresh, never at startup; the last
//! list is kept on disk and shown when the store cannot be reached. A bundle
//! is downloaded only when the user presses Install.
//!
//! Downloads go through the system's `curl`, which verifies the store's
//! TLS certificate (WebProbe's own upstream client does not, by design, as a
//! testing proxy) and honours the usual proxy variables. Every step is in the
//! event log under Extensions.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::net::Shared;

/// Why a store step failed, in words for the event log and the tab.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreError(pub String);

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for StoreError {}

impl From<String> for StoreError {
    fn from(s: String) -> Self {
        StoreError(s)
    }
}

impl From<&str> for StoreError {
    fn from(s: &str) -> Self {
        StoreError(s.to_string())
    }
}

impl From<webprobe_support::maven::FetchError> for StoreError {
    fn from(e: webprobe_support::maven::FetchError) -> Self {
        StoreError(e.to_string())
    }
}

/// The store's list: a "Version: 0" line, then one base64 record per line.
pub const LIST_URL: &str = "https://portswigger.net/bappstore/currentlist";
/// The store's page for one BApp.
pub const PAGE_URL: &str = "https://portswigger.net/bappstore/";

/// What a BApp is written in (the list's ExtensionType).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BappKind {
    Java,
    Python,
    Ruby,
    Other(u32),
}

impl BappKind {
    fn from_code(code: u32) -> Self {
        match code {
            1 => BappKind::Java,
            2 => BappKind::Python,
            3 => BappKind::Ruby,
            other => BappKind::Other(other),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            BappKind::Java => "Java",
            BappKind::Python => "Python",
            BappKind::Ruby => "Ruby",
            BappKind::Other(_) => "Other",
        }
    }
}

/// One BApp from the store's list.
#[derive(Clone, Debug, PartialEq)]
pub struct Bapp {
    pub uuid: String,
    pub name: String,
    pub author: String,
    /// The version the store shows ("ScreenVersion").
    pub version: String,
    /// The bundle's serial number, part of its download address.
    pub serial: u32,
    pub kind: BappKind,
    pub pro_only: bool,
    /// The store's rating, 0 to 500 (hundredths of a star).
    pub rating: u32,
    /// The store's popularity figure ("ExecutionScore").
    pub popularity: u64,
    /// Milliseconds since 1970.
    pub last_updated_ms: u64,
    pub revoked: bool,
    /// The store's description, HTML.
    pub description_html: String,
    pub repo_url: String,
}

impl Bapp {
    /// The description as plain text.
    pub fn description(&self) -> String {
        html_to_text(&self.description_html)
    }

    /// The store page for this BApp.
    pub fn page_url(&self) -> String {
        format!("{PAGE_URL}{}", self.uuid)
    }

    /// The bundle's address: built from the uuid and serial on
    /// PortSwigger's own host. The list's DownloadUrl is left alone on
    /// purpose, so the list cannot point a download elsewhere (#1676).
    fn bundle_url(&self) -> String {
        format!(
            "https://portswigger.net/bappstore/bapps/download/{}/{}",
            self.uuid, self.serial
        )
    }

    /// The rating as stars, 0 to 5.
    pub fn stars(&self) -> f32 {
        self.rating.min(500) as f32 / 100.0
    }

    /// Whether WebProbe can load it: Java always; Python and Ruby with a
    /// Jython or JRuby JAR (Extensions > Extension settings).
    pub fn can_load(&self) -> Result<(), StoreError> {
        if self.revoked {
            return Err("PortSwigger has withdrawn this BApp.".into());
        }
        match self.kind {
            // With no Jython JAR set, Install fetches one first
            // (ensure_jython); with no JRuby JAR it says where to set one.
            BappKind::Java | BappKind::Python | BappKind::Ruby => Ok(()),
            BappKind::Other(code) => Err(format!("Unknown BApp type {code}.").into()),
        }
    }
}

/// The BApps in the store's list text, sorted by name. Records that do not
/// decode or have no Uuid are skipped.
pub fn parse_list(text: &str) -> Vec<Bapp> {
    use base64::Engine as _;
    let engine = base64::engine::general_purpose::STANDARD;
    let mut out: Vec<Bapp> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for line in text.lines().map(str::trim).filter(|l| l.len() >= 40) {
        if !line
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
        {
            continue;
        }
        let Ok(bytes) = engine.decode(line) else {
            continue;
        };
        let decoded = String::from_utf8_lossy(&bytes);
        for record in decoded.split("\n\n") {
            if let Some(b) = parse_record(record)
                && seen.insert(b.uuid.clone())
            {
                out.push(b);
            }
        }
    }
    out.sort_by_key(|b| b.name.to_lowercase());
    out
}

fn parse_record(record: &str) -> Option<Bapp> {
    use base64::Engine as _;
    let mut fields = std::collections::HashMap::new();
    for line in record.lines() {
        if let Some((k, v)) = line.split_once(": ") {
            fields.insert(k.trim(), v.trim());
        }
    }
    let get = |k: &str| fields.get(k).copied().unwrap_or_default().to_string();
    let num = |k: &str| {
        fields
            .get(k)
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
    };
    let uuid = get("Uuid");
    let name = get("Name");
    // A Uuid is 32 hex digits; it becomes a directory name and a URL path.
    if uuid.len() != 32 || !uuid.bytes().all(|b| b.is_ascii_hexdigit()) || name.is_empty() {
        return None;
    }
    let description_html = fields
        .get("Description")
        .and_then(|d| base64::engine::general_purpose::STANDARD.decode(d).ok())
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default();
    Some(Bapp {
        name,
        author: get("Author"),
        version: get("ScreenVersion"),
        serial: num("SerialVersion") as u32,
        kind: BappKind::from_code(num("ExtensionType") as u32),
        pro_only: get("ProOnly").eq_ignore_ascii_case("true"),
        rating: num("Rating") as u32,
        popularity: num("ExecutionScore"),
        last_updated_ms: num("LastUpdated"),
        revoked: get("Revoked").eq_ignore_ascii_case("true"),
        description_html,
        repo_url: get("RepoUrl"),
        uuid,
    })
}

/// HTML to readable text: tags dropped (block ends become line breaks, list
/// items bullets), the common entities decoded, blank runs collapsed.
pub fn html_to_text(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut rest = html;
    // The open link: its address, and where its text starts in `out`.
    let mut link: Option<(String, usize)> = None;
    while let Some(i) = rest.find('<') {
        out.push_str(&rest[..i]);
        let Some(j) = rest[i..].find('>') else {
            rest = "";
            break;
        };
        let source = rest[i + 1..i + j].trim();
        let tag = source.to_ascii_lowercase();
        let name = tag
            .trim_start_matches('/')
            .split([' ', '/'])
            .next()
            .unwrap_or("");
        match name {
            "a" if !tag.starts_with('/') => {
                link = href_of(source).map(|address| (address, out.len()));
            }
            // The address follows the link's text, unless it is the text.
            "a" => {
                if let Some((address, from)) = link.take()
                    && out.get(from..).is_some_and(|text| text.trim() != address)
                {
                    out.push_str(&format!(" ({address})"));
                }
            }
            "li" if !tag.starts_with('/') => {
                // One bullet per line, with no blank line between them.
                while out.ends_with([' ', '\t', '\n']) {
                    out.pop();
                }
                out.push_str("\n• ");
            }
            // A block inside a list item stays on the bullet's line.
            "br" | "p" | "div" | "ul" | "ol" | "pre" | "h1" | "h2" | "h3" | "h4" | "tr"
                if !out.trim_end_matches(' ').ends_with('•') =>
            {
                out.push('\n');
            }
            _ => {}
        }
        rest = &rest[i + j + 1..];
    }
    out.push_str(rest);
    let decoded = decode_entities(&out);
    let mut text = String::new();
    let mut blank = 0;
    for line in decoded
        .lines()
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
    {
        if line.is_empty() {
            blank += 1;
            if blank == 1 && !text.is_empty() {
                text.push('\n');
            }
            continue;
        }
        blank = 0;
        text.push_str(&line);
        text.push('\n');
    }
    text.trim().to_string()
}

/// The web address an `<a ...>` tag (without its brackets) links to.
fn href_of(tag: &str) -> Option<String> {
    let at = tag.to_ascii_lowercase().find("href")? + 4;
    let value = tag[at..].trim_start().strip_prefix('=')?.trim_start();
    let address = match value.chars().next()? {
        q @ ('"' | '\'') => value[1..].split(q).next()?,
        _ => value.split_whitespace().next()?,
    }
    .trim();
    let low = address.to_ascii_lowercase();
    (low.starts_with("https://") || low.starts_with("http://")).then(|| address.to_string())
}

/// The character references store descriptions use: numeric ones and the
/// common named ones. An unknown name is left as it is.
fn decode_entities(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let end = rest[1..].find(';').map(|j| j + 1).filter(|&j| j <= 10);
        let Some(end) = end else {
            out.push('&');
            rest = &rest[1..];
            continue;
        };
        let name = &rest[1..end];
        let ch = if let Some(num) = name.strip_prefix('#') {
            let code = match num.strip_prefix(['x', 'X']) {
                Some(hex) => u32::from_str_radix(hex, 16).ok(),
                None => num.parse::<u32>().ok(),
            };
            code.and_then(char::from_u32)
        } else {
            Some(match name {
                "amp" => '&',
                "lt" => '<',
                "gt" => '>',
                "quot" => '"',
                "apos" => '\'',
                "nbsp" => ' ',
                "rarr" => '→',
                "larr" => '←',
                "harr" => '↔',
                "hellip" => '…',
                "mdash" => '—',
                "ndash" => '–',
                "bull" => '•',
                "middot" => '·',
                "lsquo" => '‘',
                "rsquo" => '’',
                "ldquo" => '“',
                "rdquo" => '”',
                "laquo" => '«',
                "raquo" => '»',
                "copy" => '©',
                "reg" => '®',
                "trade" => '™',
                "times" => '×',
                _ => {
                    out.push('&');
                    rest = &rest[1..];
                    continue;
                }
            })
        };
        match ch {
            Some(c) => out.push(c),
            None => out.push_str(&rest[..=end]),
        }
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    out
}

/// Where the store's files live: the list and the downloaded bundles.
pub fn store_dir() -> PathBuf {
    crate::paths::Lookup::process().data_dir().join("bapps")
}

const LIST_CACHE: &str = "currentlist.txt";

/// Fetches an address: at most so many bytes, within so many seconds.
type Get<'a> = &'a dyn Fn(&str, u64, u32) -> Result<Vec<u8>, StoreError>;
/// Loads an extension into the host: its name, or why it did not load.
type Start<'a> =
    &'a dyn Fn(&Arc<Shared>, crate::ext_store::Installed) -> Result<String, StoreError>;

/// Where the store's bytes come from and where its files go: curl and
/// [`store_dir`], or a test's own.
struct Source<'a> {
    get: Get<'a>,
    dir: PathBuf,
}

impl Source<'static> {
    fn online() -> Self {
        Source {
            get: &curl_get,
            dir: store_dir(),
        }
    }
}

/// The list fetched last time, and when, if there is one.
pub fn load_cached() -> Option<(Vec<Bapp>, std::time::SystemTime)> {
    load_cached_from(&store_dir())
}

fn load_cached_from(dir: &Path) -> Option<(Vec<Bapp>, std::time::SystemTime)> {
    let path = dir.join(LIST_CACHE);
    let when = std::fs::metadata(&path).and_then(|m| m.modified()).ok()?;
    let text = std::fs::read_to_string(&path).ok()?;
    let list = parse_list(&text);
    (!list.is_empty()).then_some((list, when))
}

/// Fetch the store's list (and keep it for next time). Logged.
pub fn fetch(shared: &Shared) -> Result<Vec<Bapp>, StoreError> {
    fetch_from(shared, &Source::online())
}

fn fetch_from(shared: &Shared, store: &Source<'_>) -> Result<Vec<Bapp>, StoreError> {
    shared.log(&format!("BApp Store: fetching the list from {LIST_URL}"));
    let result = (store.get)(LIST_URL, 32 << 20, 60).and_then(|bytes| {
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let list = parse_list(&text);
        if list.is_empty() {
            return Err("the store answered, but with no BApps in its list".into());
        }
        let _ = std::fs::create_dir_all(&store.dir);
        if let Err(e) = write_atomic(&store.dir.join(LIST_CACHE), text.as_bytes()) {
            shared.log(&format!(
                "BApp Store: could not keep the list for offline use: {e}"
            ));
        }
        Ok(list)
    });
    match &result {
        Ok(list) => {
            shared.log(&format!("BApp Store: {} BApps in the store", list.len()));
            for note in installed_notes(list, &sources(shared)) {
                shared.log(&format!("BApp Store: {note}"));
            }
        }
        Err(e) => shared.log(&format!("BApp Store: could not fetch the list: {e}")),
    }
    result
}

/// GET `url`: at most `max_bytes`, within `secs` seconds.
fn curl_get(url: &str, max_bytes: u64, secs: u32) -> Result<Vec<u8>, StoreError> {
    let limit = webprobe_support::curl::Limit {
        bytes: max_bytes,
        seconds: secs,
    };
    webprobe_support::curl::get(url, limit).map_err(|e| StoreError(e.to_string()))
}

/// The sources of the installed extensions, those that did not load
/// included.
pub fn sources(shared: &Shared) -> Vec<String> {
    crate::ext_host::with_host(shared, |h| {
        h.extensions
            .iter()
            .filter_map(|e| e.source.as_ref())
            .chain(&h.not_loaded)
            .map(|s| s.source.clone())
            .collect()
    })
}

/// How a BApp of the list stands in this installation (#1678).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    NotInstalled,
    Installed,
    /// Installed from an older bundle than the store has now.
    Update {
        installed: u32,
    },
    /// Installed, and withdrawn by the store since.
    Withdrawn,
}

impl Standing {
    /// `serial` is the installed bundle's: `None` when the BApp is not
    /// installed, `Some(None)` when its folder does not say.
    pub fn of(b: &Bapp, serial: Option<Option<u32>>) -> Standing {
        match serial {
            None => Standing::NotInstalled,
            Some(_) if b.revoked => Standing::Withdrawn,
            Some(Some(installed)) if installed < b.serial => Standing::Update { installed },
            Some(_) => Standing::Installed,
        }
    }
}

/// The installed BApps by uuid, with the serial of the bundle each runs.
pub fn installed_serials(sources: &[String]) -> BTreeMap<String, Option<u32>> {
    sources
        .iter()
        .filter_map(|s| Some((uuid_of(s)?.to_string(), serial_of(s))))
        .collect()
}

/// What the store's list says about the installed BApps that is worth a
/// line in the event log: updates, and BApps withdrawn since.
fn installed_notes(list: &[Bapp], sources: &[String]) -> Vec<String> {
    let serials = installed_serials(sources);
    list.iter()
        .filter_map(|b| match Standing::of(b, serials.get(&b.uuid).copied()) {
            Standing::Update { .. } => Some(format!(
                "an update of {} is available ({})",
                b.name, b.version
            )),
            Standing::Withdrawn => Some(format!(
                "{} is installed but PortSwigger has withdrawn it from the store",
                b.name
            )),
            Standing::NotInstalled | Standing::Installed => None,
        })
        .collect()
}

/// The BApp uuid an installed extension's source comes from: the folder
/// after `bapps/` in its path.
pub fn uuid_of(source: &str) -> Option<&str> {
    let sep = std::path::MAIN_SEPARATOR;
    let marker = format!("bapps{sep}");
    let at = source.find(&marker)? + marker.len();
    let rest = &source[at..];
    let end = rest.find(sep)?;
    (end > 0).then(|| &rest[..end])
}

/// The serial of the bundle an installed extension's source is in: the
/// folder after the uuid.
fn serial_of(source: &str) -> Option<u32> {
    let sep = std::path::MAIN_SEPARATOR;
    let uuid = uuid_of(source)?;
    let marker = format!("bapps{sep}{uuid}{sep}");
    let rest = &source[source.find(&marker)? + marker.len()..];
    rest.split(sep).next()?.parse().ok()
}

/// Whether an installed extension's source is this BApp (any version).
pub fn is_from(source: &str, uuid: &str) -> bool {
    let marker = format!(
        "{}{uuid}{}",
        std::path::MAIN_SEPARATOR,
        std::path::MAIN_SEPARATOR
    );
    source.contains(&format!("bapps{marker}"))
}

/// Download a BApp's bundle and work out what to load: the bundle itself
/// for Java (the Montoya bridge unpacks its nested jars), the entry-point
/// script unpacked from it for Python and Ruby.
fn download(
    shared: &Shared,
    b: &Bapp,
    store: &Source<'_>,
) -> Result<crate::ext_store::Installed, StoreError> {
    let url = b.bundle_url();
    shared.log(&format!(
        "BApp Store: downloading {} {} from {url}",
        b.name, b.version
    ));
    let bytes = (store.get)(&url, 256 << 20, 300)?;
    if !bytes.starts_with(b"PK\x03\x04") {
        return Err("the download is not a BApp bundle (not a zip file)".into());
    }
    let dir = store.dir.join(&b.uuid).join(b.serial.to_string());
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let bundle = dir.join(format!("{}.bapp", file_safe(&b.name)));
    // Record what was installed (#1676): the bundle's SHA-256 goes in the
    // event log and beside the bundle; a later download of the same uuid and
    // serial that differs is reported.
    let sha = sha256_hex(&bytes);
    let sha_file = dir.join("bundle.sha256");
    if let Ok(before) = std::fs::read_to_string(&sha_file)
        && before.trim() != sha
    {
        shared.log(&format!(
            "BApp Store: warning: {} {} (serial {}) differs from the copy downloaded before (SHA-256 {} then, {sha} now)",
            b.name,
            b.version,
            b.serial,
            before.trim()
        ));
    }
    write_atomic(&bundle, &bytes)?;
    write_atomic(&sha_file, sha.as_bytes())?;
    shared.log(&format!(
        "BApp Store: downloaded {} ({} KB, SHA-256 {sha}) to {}",
        b.name,
        bytes.len() / 1024,
        bundle.display()
    ));
    let source = match b.kind {
        BappKind::Python | BappKind::Ruby => {
            // A file of an earlier unpacking that this bundle does not have
            // must not stay importable.
            let unpacked = dir.join("files");
            if unpacked.exists() {
                std::fs::remove_dir_all(&unpacked)
                    .map_err(|e| format!("{}: {e}", unpacked.display()))?;
            }
            let files = unzip(&bytes, &unpacked)?;
            // The manifest's EntryPoint, else the one script that defines
            // BurpExtender; never a guess by zip order (#1679).
            let entry = entry_point(&bytes)
                .and_then(|e| files.iter().find(|f| f.ends_with(&e)).cloned())
                .or_else(|| script_entry(&files))
                .ok_or(
                    "the bundle names no entry point and no single script defines BurpExtender",
                )?;
            entry.to_string_lossy().into_owned()
        }
        _ => bundle.to_string_lossy().into_owned(),
    };
    Ok(crate::ext_store::Installed {
        kind: crate::ext_store::Kind::Java,
        source,
        ..Default::default()
    })
}

/// The Jython release a Python BApp runs on when none is set.
pub const JYTHON_VERSION: &str = "2.7.4";

/// [`jython_ready`], read again at most every two seconds: for the store's
/// detail pane, which draws every frame.
pub fn jython_ready_recent() -> bool {
    static LAST: std::sync::Mutex<Option<(std::time::Instant, bool)>> = std::sync::Mutex::new(None);
    let mut last = LAST.lock().unwrap_or_else(|p| p.into_inner());
    match *last {
        Some((at, ready)) if at.elapsed() < std::time::Duration::from_secs(2) => ready,
        _ => {
            let ready = jython_ready();
            *last = Some((std::time::Instant::now(), ready));
            ready
        }
    }
}

/// Whether a Jython standalone JAR is set (or given by WEBPROBE_JYTHON_JAR)
/// and present.
pub fn jython_ready() -> bool {
    crate::ext_store::load_ext_settings()
        .python_env()
        .jython_jar
        .is_some_and(|p| p.is_file())
}

/// The Jython standalone JAR Python BApps run on: the one set under
/// Extension settings, else Jython from Maven Central, pinned by SHA-256
/// (`webprobe_support::maven::JYTHON_STANDALONE`), and saved as the setting.
/// One caller at a time (#1677): a second install finds the jar set.
pub fn ensure_jython(shared: &Shared) -> Result<PathBuf, StoreError> {
    static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _one = ONE.lock().unwrap_or_else(|p| p.into_inner());
    let with = JythonSetup {
        load: &crate::ext_store::load_ext_settings,
        save: &crate::ext_store::save_ext_settings,
        fetch: &|| webprobe_support::maven::JYTHON_STANDALONE.ensure(),
    };
    set_up_jython(shared, &with)
}

/// The parts of [`ensure_jython`] a test stands in for.
struct JythonSetup<'a> {
    load: &'a dyn Fn() -> webprobe_support::ext::ExtSettings,
    save: &'a dyn Fn(&webprobe_support::ext::ExtSettings) -> std::io::Result<()>,
    fetch: &'a dyn Fn() -> Result<PathBuf, webprobe_support::maven::FetchError>,
}

fn set_up_jython(shared: &Shared, with: &JythonSetup<'_>) -> Result<PathBuf, StoreError> {
    let set = (with.load)().python_env().jython_jar;
    if let Some(jar) = set.filter(|p| p.is_file()) {
        return Ok(jar);
    }
    let art = webprobe_support::maven::JYTHON_STANDALONE;
    if !art.cached_path().is_file() {
        shared.log(&format!(
            "BApp Store: downloading Jython {} for Python BApps from {}",
            art.version,
            art.url()
        ));
    }
    let jar = (with.fetch)()?;
    shared.log(&format!(
        "BApp Store: Jython {} at {} (SHA-256 {})",
        art.version,
        jar.display(),
        art.sha256
    ));
    // Read the settings again just before writing, so a change saved in
    // Extension settings meanwhile is kept.
    let mut settings = (with.load)();
    settings.jython_jar = jar.to_string_lossy().into_owned();
    (with.save)(&settings).map_err(|e| format!("could not save the Jython setting: {e}"))?;
    Ok(jar)
}

/// Write `bytes` to `path` through a temporary file and a rename, so a crash
/// or a full disk never leaves a cut file under the final name (#1677).
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    crate::files::write_atomic(path, bytes)
        .map_err(|e| StoreError(format!("{}: {e}", path.display())))
}

/// Lower-case hex SHA-256.
fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The parts of an install that reach outside the store's own files, so a
/// test can stand in for the network, the JVM and the user's settings.
struct Install<'a> {
    store: Source<'a>,
    jython: &'a dyn Fn(&Shared) -> Result<PathBuf, StoreError>,
    start: Start<'a>,
    /// Save the extension list.
    save: &'a dyn Fn(&Shared) -> Result<(), StoreError>,
}

/// The BApps being installed, each with the session it is for: an update at
/// start and one the user asks for must not both load the same BApp.
static BUSY: std::sync::Mutex<Vec<(usize, String)>> = std::sync::Mutex::new(Vec::new());

fn busy() -> std::sync::MutexGuard<'static, Vec<(usize, String)>> {
    BUSY.lock().unwrap_or_else(|p| p.into_inner())
}

/// A BApp's place in [`BUSY`], given up when this is dropped.
struct Busy((usize, String));

impl Busy {
    /// None while another install of the BApp runs in this session.
    fn claim(shared: &Arc<Shared>, uuid: &str) -> Option<Busy> {
        let key = (Arc::as_ptr(shared) as usize, uuid.to_string());
        let mut busy = busy();
        if busy.contains(&key) {
            return None;
        }
        busy.push(key.clone());
        Some(Busy(key))
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        busy().retain(|key| *key != self.0);
    }
}

/// Download `b`, load it and add it to the saved extension list, or put it
/// in the place of the version installed now (#1678). An update that does
/// not download or load leaves the installed version running.
fn install(shared: &Arc<Shared>, b: &Bapp, with: &Install<'_>) -> Result<String, StoreError> {
    let name = &b.name;
    let Some(_busy) = Busy::claim(shared, &b.uuid) else {
        return Err(format!("{name} is already being installed").into());
    };
    let failed = |e: StoreError| {
        shared.log(&format!("BApp Store: could not install {name}: {e}"));
        e
    };
    if b.kind == BappKind::Python {
        (with.jython)(shared)
            .map_err(|e| failed(format!("Jython is needed and could not be set up: {e}").into()))?;
    }
    let jruby = || crate::ext_store::load_ext_settings().jruby_jar();
    if b.kind == BappKind::Ruby && !jruby().is_some_and(|p| p.is_file()) {
        return Err(failed(
            "a Ruby BApp needs a complete JRuby JAR: set its location under Extensions > Extensions settings, Ruby environment".into(),
        ));
    }
    let mut item = download(shared, b, &with.store).map_err(failed)?;
    let old = take_installed(shared, &b.uuid, &item.source);
    if let Some(old) = &old {
        item.enabled = old.entry.enabled;
        item.routing = old.entry.routing.clone();
        item.auto_reload = old.entry.auto_reload;
    }
    let source = item.source.clone();
    let on = item.enabled;
    let loaded = match (with.start)(shared, item) {
        Ok(loaded) => loaded,
        Err(e) => {
            shared.log(&format!(
                "BApp Store: {name} was downloaded but did not load: {e}"
            ));
            if let Some(old) = old {
                put_back(shared, name, &source, old, with);
            }
            return Err(e);
        }
    };
    if let Some(old) = &old {
        if let Some(at) = old.at {
            move_to(shared, &source, at);
        }
        if old.entry.source != source {
            crate::ext_host::with_host(shared, |h| h.saved_data.remove(&old.entry.source));
        }
    }
    match (with.save)(shared) {
        // The saved list no longer names the old bundle, so it can go.
        Ok(()) => clean_up(shared, &with.store.dir, &b.uuid),
        Err(e) => shared.log(&format!("Could not save the extension list: {e}")),
    }
    shared.log(&format!(
        "BApp Store: installed {name} ({} {loaded})",
        if on { "loaded as" } else { "switched off:" }
    ));
    Ok(loaded)
}

/// The version of a BApp an install takes the place of.
struct Old {
    entry: crate::ext_store::Installed,
    /// Where it stood among the loaded extensions; `None` when it was
    /// remembered but had not loaded.
    at: Option<usize>,
}

/// Take the installed version of a BApp out of the host, for the bundle at
/// `source` to take its place. The data the extension saved is kept by
/// source, so it is filed under the new one as well.
fn take_installed(shared: &Shared, uuid: &str, source: &str) -> Option<Old> {
    let (old, unloaded) = crate::ext_host::with_host(shared, |h| {
        let from_here = |s: &crate::ext_store::Installed| is_from(&s.source, uuid);
        let at = h
            .extensions
            .iter()
            .position(|e| e.source.as_ref().is_some_and(from_here));
        let (entry, live, unloaded) = match at {
            Some(at) => {
                let ext = h.extensions.remove(at);
                let entry = crate::ext_store::Installed {
                    enabled: ext.enabled,
                    ..ext.source.clone()?
                };
                (entry, ext.hooks.extension_data(), Some(ext))
            }
            None => {
                let i = h.not_loaded.iter().position(from_here)?;
                (h.not_loaded.remove(i), None, None)
            }
        };
        let key = entry.source.trim().to_string();
        if let Some(data) = live.or_else(|| h.saved_data.get(&key).cloned()) {
            h.saved_data.insert(source.to_string(), data.clone());
            h.saved_data.insert(key, data);
        }
        Some((Old { entry, at }, unloaded))
    })?;
    // Dropped outside the host's lock: unloading runs the extension's code.
    drop(unloaded);
    Some(old)
}

/// The bundle at `source` did not load: run the version it was to replace.
fn put_back(shared: &Arc<Shared>, name: &str, source: &str, old: Old, with: &Install<'_>) {
    let Old { entry, at } = old;
    if entry.source != source {
        crate::ext_host::with_host(shared, |h| h.saved_data.remove(source));
    }
    let Some(at) = at else {
        crate::ext_host::with_host(shared, |h| h.not_loaded.push(entry));
        return;
    };
    match (with.start)(shared, entry.clone()) {
        Ok(_) => {
            move_to(shared, &entry.source, at);
            shared.log(&format!(
                "BApp Store: the installed version of {name} is running again"
            ));
        }
        Err(e) => {
            shared.log(&format!(
                "BApp Store: the installed version of {name} did not start again: {e}"
            ));
            crate::ext_host::with_host(shared, |h| h.not_loaded.push(entry));
        }
    }
}

/// Move the extension loaded from `source`, just added at the end, to where
/// the version it replaces stood.
fn move_to(shared: &Shared, source: &str, at: usize) {
    crate::ext_host::with_host(shared, |h| {
        let from = h
            .extensions
            .iter()
            .rposition(|e| e.source.as_ref().is_some_and(|s| s.source == source));
        if let Some(from) = from
            && at < from
        {
            let ext = h.extensions.remove(from);
            h.extensions.insert(at, ext);
        }
    });
}

/// Delete the downloaded bundles of a BApp that no installed extension is
/// loaded from: older serials after an update, all of them after a removal.
fn clean_up(shared: &Shared, dir: &Path, uuid: &str) {
    // The uuid is a folder name here: only what the list's parser accepts.
    if uuid.len() != 32 || !uuid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return;
    }
    let sources = sources(shared);
    let bapp = dir.join(uuid);
    let Ok(entries) = std::fs::read_dir(&bapp) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let is_serial = entry
            .file_name()
            .to_str()
            .is_some_and(|n| n.parse::<u32>().is_ok());
        let used = sources.iter().any(|s| Path::new(s).starts_with(&path));
        if !is_serial || used {
            continue;
        }
        shared.log(&match std::fs::remove_dir_all(&path) {
            Ok(()) => format!("BApp Store: deleted {}", path.display()),
            Err(e) => format!("BApp Store: could not delete {}: {e}", path.display()),
        });
    }
    // Only when nothing is left in it.
    let _ = std::fs::remove_dir(&bapp);
}

/// An extension with this source was removed from the list: delete its
/// bundle when it came from the store, in the background.
pub fn removed_in_background(shared: &Arc<Shared>, source: &str) {
    let Some(uuid) = uuid_of(source).map(str::to_string) else {
        return;
    };
    let shared = Arc::clone(shared);
    crate::util::spawn_contained("bapp_clean_up", move || {
        clean_up(&shared, &store_dir(), &uuid);
    });
}

/// An install from the store itself, into the user's extension list.
fn online() -> Install<'static> {
    Install {
        store: Source::online(),
        jython: &ensure_jython,
        start: &|shared, item| {
            let (tx, rx) = std::sync::mpsc::channel();
            crate::ext_store::start_in_background(shared, item, move |res| {
                let _ = tx.send(res);
            });
            rx.recv()
                .unwrap_or_else(|_| Err("the loader stopped".into()))
                .map_err(StoreError)
        },
        save: &|shared| {
            crate::ext_store::save(&crate::ext_store::current(shared))
                .map_err(|e| StoreError(e.to_string()))
        },
    }
}

/// "Automatically update installed BApps on startup": ask the store and
/// install what is newer than the installed version, one after another. Each
/// step is in the event log. Runs on the caller's thread, when the setting
/// is on.
pub fn update_at_start(shared: &Arc<Shared>) {
    if webprobe_support::ext::load_ext_settings().update_bapps_on_startup {
        update_with(shared, &online());
    }
}

fn update_with(shared: &Arc<Shared>, with: &Install<'_>) {
    // Nothing from the store is installed: it is not asked.
    if installed_serials(&sources(shared)).is_empty() {
        return;
    }
    // A failure is in the event log.
    let Ok(list) = fetch_from(shared, &with.store) else {
        return;
    };
    for b in &list {
        // Read again for each: the user may remove one meanwhile.
        let serial = installed_serials(&sources(shared)).get(&b.uuid).copied();
        if matches!(Standing::of(b, serial), Standing::Update { .. }) && b.can_load().is_ok() {
            // Logged by the install, which leaves the old version in place.
            let _ = install(shared, b, with);
            shared.wake();
        }
    }
}

/// Install or update `b` in the background. `done` gets the loaded
/// extension's name or the reason it failed.
pub fn install_in_background(
    shared: &Arc<Shared>,
    b: Bapp,
    done: impl FnOnce(Result<String, StoreError>) + Send + 'static,
) {
    let shared = Arc::clone(shared);
    crate::util::spawn_contained("bapp_install", move || {
        let result = install(&shared, &b, &online());
        shared.wake();
        done(result);
    });
}

/// A name usable as a file name.
fn file_safe(name: &str) -> String {
    let s: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if s.is_empty() { "bapp".into() } else { s }
}

/// The bundle manifest's EntryPoint (BappManifest.bmf), if it has one.
fn entry_point(zip: &[u8]) -> Option<String> {
    let manifest = zip_entries(zip)
        .ok()?
        .into_iter()
        .find(|e| e.name.eq_ignore_ascii_case("BappManifest.bmf"))?;
    let text = String::from_utf8(read_entry(zip, &manifest).ok()?).ok()?;
    text.lines()
        .find_map(|l| l.strip_prefix("EntryPoint:"))
        .map(|e| e.trim().replace('\\', "/"))
        .filter(|e| !e.is_empty())
}

struct ZipEntry {
    name: String,
    method: u16,
    compressed: usize,
    size: usize,
    local_offset: usize,
}

fn u16_at(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(i..i + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(i..i + 4)?.try_into().ok()?))
}

/// The entries of a zip file, from its central directory.
fn zip_entries(zip: &[u8]) -> Result<Vec<ZipEntry>, StoreError> {
    let bad = || StoreError::from("the bundle is not a readable zip file".to_string());
    let start = zip.len().saturating_sub(22 + 65_535);
    let eocd = (start..zip.len().saturating_sub(21))
        .rev()
        .find(|&i| zip[i..].starts_with(b"PK\x05\x06"))
        .ok_or_else(bad)?;
    let count = u16_at(zip, eocd + 10).ok_or_else(bad)? as usize;
    let mut at = u32_at(zip, eocd + 16).ok_or_else(bad)? as usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        if !zip.get(at..).is_some_and(|r| r.starts_with(b"PK\x01\x02")) {
            return Err(bad());
        }
        let method = u16_at(zip, at + 10).ok_or_else(bad)?;
        let compressed = u32_at(zip, at + 20).ok_or_else(bad)? as usize;
        let size = u32_at(zip, at + 24).ok_or_else(bad)? as usize;
        let name_len = u16_at(zip, at + 28).ok_or_else(bad)? as usize;
        let extra_len = u16_at(zip, at + 30).ok_or_else(bad)? as usize;
        let comment_len = u16_at(zip, at + 32).ok_or_else(bad)? as usize;
        let local_offset = u32_at(zip, at + 42).ok_or_else(bad)? as usize;
        let name = zip.get(at + 46..at + 46 + name_len).ok_or_else(bad)?;
        out.push(ZipEntry {
            name: String::from_utf8_lossy(name).replace('\\', "/"),
            method,
            compressed,
            size,
            local_offset,
        });
        at += 46 + name_len + extra_len + comment_len;
    }
    Ok(out)
}

/// One entry's bytes (stored or deflated).
/// Largest file unpacked from a bundle.
const ENTRY_MAX: usize = 64 << 20;

fn too_big(e: &ZipEntry) -> StoreError {
    StoreError(format!(
        "{}: larger than {} MB; not unpacked",
        e.name,
        ENTRY_MAX >> 20
    ))
}

/// The unpacked .py file that defines `class BurpExtender`, when exactly one
/// does.
fn script_entry(files: &[PathBuf]) -> Option<PathBuf> {
    let mut hits = files.iter().filter(|f| {
        f.extension().is_some_and(|x| x == "py" || x == "rb")
            && std::fs::read_to_string(f).is_ok_and(|s| {
                s.lines()
                    .any(|l| l.trim_start().starts_with("class BurpExtender"))
            })
    });
    let first = hits.next()?.clone();
    hits.next().is_none().then_some(first)
}

fn read_entry(zip: &[u8], e: &ZipEntry) -> Result<Vec<u8>, StoreError> {
    let bad = || StoreError::from(format!("{}: unreadable in the bundle", e.name));
    let at = e.local_offset;
    if !zip.get(at..).is_some_and(|r| r.starts_with(b"PK\x03\x04")) {
        return Err(bad());
    }
    let data_at = at
        + 30
        + u16_at(zip, at + 26).ok_or_else(bad)? as usize
        + u16_at(zip, at + 28).ok_or_else(bad)? as usize;
    let data = zip.get(data_at..data_at + e.compressed).ok_or_else(bad)?;
    match e.method {
        0 if data.len() > ENTRY_MAX => Err(too_big(e)),
        0 => Ok(data.to_vec()),
        8 => {
            use std::io::Read as _;
            if e.size > ENTRY_MAX {
                return Err(too_big(e));
            }
            // Deflate gains at most about 1,032 to 1: a size the data cannot
            // reach is not worth the memory.
            let mut out = Vec::with_capacity(e.size.min(data.len().saturating_mul(1032)));
            flate2::read::DeflateDecoder::new(data)
                .take(ENTRY_MAX as u64 + 1)
                .read_to_end(&mut out)
                .map_err(|_| bad())?;
            // A cut entry is an error, never a shorter file (#1679).
            if out.len() > ENTRY_MAX {
                return Err(too_big(e));
            }
            if out.len() != e.size {
                return Err(bad());
            }
            Ok(out)
        }
        _ => Err(format!(
            "{}: compression method {} is not supported",
            e.name, e.method
        )
        .into()),
    }
}

/// Unpack a zip into `dest`; returns the files written. Entries that would
/// land outside `dest` are refused.
fn unzip(zip: &[u8], dest: &Path) -> Result<Vec<PathBuf>, StoreError> {
    let mut files = Vec::new();
    let mut total = 0usize;
    for e in zip_entries(zip)? {
        if e.name.ends_with('/') {
            continue;
        }
        let rel = Path::new(&e.name);
        // A colon is a drive or a second stream of a file on Windows.
        if e.name.contains([':', '\0'])
            || rel.is_absolute()
            || rel
                .components()
                .any(|c| !matches!(c, std::path::Component::Normal(_)))
        {
            return Err(format!("{}: the bundle names a file outside its folder", e.name).into());
        }
        let bytes = read_entry(zip, &e)?;
        total += bytes.len();
        if total > 256 << 20 {
            return Err("the bundle unpacks to more than 256 MB".into());
        }
        let path = dest.join(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|err| format!("{}: {err}", parent.display()))?;
        }
        std::fs::write(&path, bytes).map_err(|err| format!("{}: {err}", path.display()))?;
        files.push(path);
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    fn record(uuid: &str, name: &str, kind: u32) -> String {
        let desc = base64::engine::general_purpose::STANDARD
            .encode("<p>Does <b>things</b> &amp; more.</p><ul><li>one</li><li>two</li></ul>");
        let rec = format!(
            "Type: 1000\nVersion: 0\nUuid: {uuid}\nExtensionType: {kind}\nName: {name}\nScreenVersion: 1.2\nSerialVersion: 5\nProOnly: True\nAuthor: A. Author\nDescription: {desc}\nRating: 430\nRevoked: False\nDownloadUrl: https://portswigger.net/bappstore/bapps/download/{uuid}/5\nExecutionScore: 6214\nLastUpdated: 1664272774223\nRepoUrl: https://github.com/portswigger/x"
        );
        base64::engine::general_purpose::STANDARD.encode(rec)
    }

    #[test]
    fn the_store_list_parses_into_bapps() {
        let text = format!(
            "Version: 0\n\n{}\n{}\nnot base64 at all, but long enough to be looked at\n{}\n",
            record("444407b96d9c4de0adb7aed89e826122", "Zeta", 2),
            record("e2a137ad44984ccb908375fa5b2c618d", "alpha", 1),
            record("../../etc/passwd000000000000000000", "Evil", 1),
        );
        let list = parse_list(&text);
        assert_eq!(list.len(), 2, "a record without a hex Uuid is dropped");
        assert_eq!(list[0].name, "alpha", "sorted by name, any case");
        let z = &list[1];
        assert_eq!(z.kind, BappKind::Python);
        assert_eq!((z.serial, z.rating, z.popularity), (5, 430, 6214));
        assert!(z.pro_only && !z.revoked);
        assert_eq!(z.version, "1.2");
        assert_eq!(z.description(), "Does things & more.\n• one\n• two");
        assert_eq!(
            html_to_text(
                "<ul>\n\t<li>a &rarr; b</li>\n\t<li>&#39;7&#x2a;7&#39; &amp;c &bogus;</li>\n</ul>"
            ),
            "• a → b\n• '7*7' &c &bogus;"
        );
        assert!((z.stars() - 4.3).abs() < 1e-6);
        assert!(
            z.can_load().is_ok(),
            "Python installs, fetching Jython first when needed"
        );
        assert!(list[0].can_load().is_ok(), "Java loads as it is");
    }

    #[test]
    fn installed_sources_are_matched_to_their_bapp() {
        let sep = std::path::MAIN_SEPARATOR;
        let src = format!(
            "{sep}home{sep}u{sep}.local{sep}share{sep}webprobe{sep}bapps{sep}e2a1{sep}3{sep}X.bapp"
        );
        assert!(is_from(&src, "e2a1"));
        assert_eq!(uuid_of(&src), Some("e2a1"));
        assert_eq!(uuid_of("/elsewhere/ext.jar"), None);
        assert!(!is_from(&src, "e2a"));
    }

    /// A zip with one stored and one deflated file, built by hand.
    fn zip_of(files: &[(&str, &[u8], bool)]) -> Vec<u8> {
        use std::io::Write as _;
        let (mut out, mut central) = (Vec::new(), Vec::new());
        for (name, data, deflate) in files {
            let body = if *deflate {
                let mut enc =
                    flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
                enc.write_all(data).unwrap();
                enc.finish().unwrap()
            } else {
                data.to_vec()
            };
            let method: u16 = if *deflate { 8 } else { 0 };
            let offset = out.len() as u32;
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&[20, 0, 0, 0]);
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&[0; 8]);
            out.extend_from_slice(&(body.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&body);
            central.extend_from_slice(b"PK\x01\x02");
            central.extend_from_slice(&[20, 0, 20, 0, 0, 0]);
            central.extend_from_slice(&method.to_le_bytes());
            central.extend_from_slice(&[0; 8]);
            central.extend_from_slice(&(body.len() as u32).to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(name.len() as u16).to_le_bytes());
            central.extend_from_slice(&[0; 12]);
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        let cd_at = out.len() as u32;
        let n = files.len() as u16;
        out.extend_from_slice(&central);
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&n.to_le_bytes());
        out.extend_from_slice(&n.to_le_bytes());
        out.extend_from_slice(&(central.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_at.to_le_bytes());
        out.extend_from_slice(&[0; 2]);
        out
    }

    #[test]
    fn python_bundles_unpack_to_their_entry_point() {
        let zip = zip_of(&[
            (
                "BappManifest.bmf",
                b"Uuid: x\nEntryPoint: src/main.py\n",
                false,
            ),
            ("src/main.py", b"from burp import IBurpExtender\n", true),
            ("src/util.py", b"x = 1\n", true),
        ]);
        assert_eq!(entry_point(&zip).as_deref(), Some("src/main.py"));
        let dir = std::env::temp_dir().join(format!("wp-bapp-unzip-{}", std::process::id()));
        let files = unzip(&zip, &dir).unwrap();
        assert_eq!(files.len(), 3);
        assert_eq!(
            std::fs::read_to_string(dir.join("src/main.py")).unwrap(),
            "from burp import IBurpExtender\n"
        );
        let evil = zip_of(&[("../escape.py", b"x", false)]);
        assert!(unzip(&evil, &dir).is_err(), "no file outside the folder");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn without_an_entry_point_only_the_file_defining_burp_extender_is_loaded() {
        let dir = std::env::temp_dir().join(format!("wp-bapp-entry-{}", std::process::id()));
        let zip = zip_of(&[
            ("helpers.py", b"def f():\n    pass\n", false),
            (
                "ext.py",
                b"from burp import IBurpExtender\nclass BurpExtender(IBurpExtender):\n    pass\n",
                true,
            ),
        ]);
        let files = unzip(&zip, &dir).unwrap();
        assert_eq!(script_entry(&files), Some(dir.join("ext.py")));
        // Two candidates, or none: no guess.
        let two = zip_of(&[
            ("a.py", b"class BurpExtender: pass\n", false),
            ("b.py", b"class BurpExtender: pass\n", false),
        ]);
        let dir2 = dir.join("two");
        assert_eq!(script_entry(&unzip(&two, &dir2).unwrap()), None);
        let none = zip_of(&[("a.py", b"x = 1\n", false)]);
        assert_eq!(
            script_entry(&unzip(&none, &dir.join("none")).unwrap()),
            None
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_entry_larger_than_the_cap_is_an_error_not_a_cut_file() {
        let e = ZipEntry {
            name: "big.jar".into(),
            method: 8,
            compressed: 0,
            size: ENTRY_MAX + 1,
            local_offset: 0,
        };
        let zip = zip_of(&[("big.jar", b"", true)]);
        let err = read_entry(&zip, &e).unwrap_err();
        assert!(err.0.contains("larger than"), "{err}");
    }

    #[test]
    fn malformed_bundles_are_refused() {
        assert!(zip_entries(b"PK\x03\x04 not really a zip").is_err());
        assert!(zip_entries(b"").is_err());
        let ok = zip_of(&[("a.txt", b"hello", true)]);
        // Cut in the middle of the data: the central directory is gone.
        assert!(zip_entries(&ok[..ok.len() / 2]).is_err());
    }

    #[test]
    fn atomic_writes_replace_the_file_whole() {
        let dir = std::env::temp_dir().join(format!("wp-bapp-atomic-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("currentlist.txt");
        write_atomic(&p, b"first").unwrap();
        write_atomic(&p, b"second").unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"second");
        let leftovers = std::fs::read_dir(&dir)
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .ends_with(".part")
            })
            .count();
        assert_eq!(leftovers, 0);
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    const UUID: &str = "e2a137ad44984ccb908375fa5b2c618d";

    struct Quiet;
    impl webprobe_support::ext::ProxyHooks for Quiet {
        fn extension_name(&self) -> &str {
            "Quiet"
        }
    }

    /// A folder for one test's store files, removed at its end.
    struct Folder(PathBuf);
    impl Folder {
        fn new(name: &str) -> Folder {
            let dir = std::env::temp_dir().join(format!("wp-bapp-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            // As in the data directory: a source is matched by this name.
            let dir = dir.join("bapps");
            std::fs::create_dir_all(&dir).unwrap();
            Folder(dir)
        }
    }
    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(self.0.parent().unwrap());
        }
    }

    fn bapp(serial: u32, kind: BappKind) -> Bapp {
        Bapp {
            serial,
            kind,
            ..parse_list(&record(UUID, "Alpha", 1)).remove(0)
        }
    }

    /// Stands in for loading: the extension joins the host, except from a
    /// bundle that holds the word `broken`.
    fn start(
        shared: &Arc<Shared>,
        item: crate::ext_store::Installed,
    ) -> Result<String, StoreError> {
        let bytes = std::fs::read(&item.source).map_err(|e| e.to_string())?;
        if bytes.windows(6).any(|w| w == b"broken") {
            return Err("no entry class".into());
        }
        let mut ext = crate::ext_host::LoadedExtension::new(Quiet);
        ext.enabled = item.enabled;
        ext.source = Some(item);
        crate::ext_host::with_host(shared, |h| h.extensions.push(ext));
        Ok("Quiet".into())
    }

    fn install_with(
        shared: &Arc<Shared>,
        dir: &Path,
        b: &Bapp,
        get: Get<'_>,
        saved: &std::cell::RefCell<Vec<Vec<String>>>,
    ) -> Result<String, StoreError> {
        install(
            shared,
            b,
            &Install {
                store: Source {
                    get,
                    dir: dir.to_path_buf(),
                },
                jython: &|_| Err("no Jython here".into()),
                start: &start,
                save: &|shared| {
                    saved.borrow_mut().push(sources(shared));
                    Ok(())
                },
            },
        )
    }

    #[test]
    fn a_download_is_checked_unpacked_and_recorded() {
        let folder = Folder::new("download");
        let shared = Shared::in_memory();
        let asked = std::cell::RefCell::new(Vec::new());
        let fetch = |b: &Bapp, body: Vec<u8>| {
            let get = |url: &str, _: u64, _: u32| {
                asked.borrow_mut().push(url.to_string());
                Ok(body.clone())
            };
            let store = Source {
                get: &get,
                dir: folder.0.clone(),
            };
            download(&shared, b, &store)
        };
        let java = bapp(7, BappKind::Java);
        let err = fetch(&java, b"<html>busy</html>".to_vec()).unwrap_err();
        assert!(err.0.contains("not a zip"), "{err}");
        assert!(!folder.0.join(UUID).exists(), "nothing is kept of it");

        let first = zip_of(&[("a.jar", b"one", false)]);
        let item = fetch(&java, first.clone()).unwrap();
        assert_eq!(std::fs::read(&item.source).unwrap(), first);
        assert!(asked.borrow()[0].ends_with(&format!("/download/{UUID}/7")));
        // The same uuid and serial with other bytes is reported.
        fetch(&java, zip_of(&[("a.jar", b"two", false)])).unwrap();
        assert!(
            shared
                .events
                .lock()
                .iter()
                .any(|e| e.contains("differs from the copy downloaded before")),
        );

        let python = bapp(8, BappKind::Python);
        let err = fetch(&python, zip_of(&[("a.py", b"x = 1\n", false)])).unwrap_err();
        assert!(err.0.contains("no entry point"), "{err}");
        let body = b"class BurpExtender: pass\n";
        let item = fetch(&python, zip_of(&[("main.py", body, true)])).unwrap();
        assert!(item.source.ends_with("main.py"));
        assert!(
            !folder.0.join(UUID).join("8/files/a.py").exists(),
            "a file of the unpacking before is gone"
        );
        let ruby = bapp(9, BappKind::Ruby);
        let body = b"class BurpExtender\nend\n";
        let item = fetch(&ruby, zip_of(&[("main.rb", body, true)])).unwrap();
        assert!(item.source.ends_with("main.rb"));
    }

    /// #1680: Jython is fetched once and set, a jar that is set is used, and
    /// a failed download leaves the settings alone.
    #[test]
    fn jython_is_fetched_when_none_is_set_and_then_kept() {
        use webprobe_support::ext::ExtSettings;
        let folder = Folder::new("jython");
        let shared = Shared::in_memory();
        let jar = folder.0.join("jython.jar");
        std::fs::write(&jar, b"jar").unwrap();
        // Set, but not there any more.
        let settings = std::cell::RefCell::new(ExtSettings {
            jython_jar: folder.0.join("gone.jar").display().to_string(),
            java_library_dir: "/libs".into(),
            ..ExtSettings::default()
        });
        let fetched = std::cell::Cell::new(0);
        let load = || settings.borrow().clone();
        let save = |new: &ExtSettings| {
            *settings.borrow_mut() = new.clone();
            Ok(())
        };
        let set_up = |fetch: &dyn Fn() -> Result<PathBuf, webprobe_support::maven::FetchError>| {
            let with = JythonSetup {
                load: &load,
                save: &save,
                fetch,
            };
            set_up_jython(&shared, &with)
        };
        let before = settings.borrow().jython_jar.clone();
        let err = set_up(&|| Err("no network".into())).unwrap_err();
        assert!(err.0.contains("no network"), "{err}");
        assert_eq!(settings.borrow().jython_jar, before);

        let fetch = || {
            fetched.set(fetched.get() + 1);
            Ok(jar.clone())
        };
        assert_eq!(set_up(&fetch).unwrap(), jar);
        assert_eq!(set_up(&fetch).unwrap(), jar);
        assert_eq!(fetched.get(), 1, "the second time it is set");
        assert_eq!(settings.borrow().jython_jar, jar.display().to_string());
        assert_eq!(settings.borrow().java_library_dir, "/libs");
    }

    #[test]
    fn the_list_is_kept_for_offline_use_and_a_bad_answer_does_not_replace_it() {
        let folder = Folder::new("list");
        let shared = Shared::in_memory();
        let good = record(UUID, "Alpha", 1);
        let answer = |body: Result<&str, &str>| {
            let get = |_: &str, _: u64, _: u32| match body {
                Ok(text) => Ok(text.as_bytes().to_vec()),
                Err(e) => Err(StoreError::from(e)),
            };
            fetch_from(
                &shared,
                &Source {
                    get: &get,
                    dir: folder.0.clone(),
                },
            )
        };
        assert!(load_cached_from(&folder.0).is_none());
        assert_eq!(answer(Ok(&good)).unwrap().len(), 1);
        assert!(answer(Ok("<html>busy</html>")).is_err());
        assert!(answer(Err("no route")).is_err());
        assert_eq!(load_cached_from(&folder.0).unwrap().0[0].name, "Alpha");
        // A cut file is no list, not a half-read record.
        std::fs::write(folder.0.join(LIST_CACHE), &good[..60]).unwrap();
        assert!(load_cached_from(&folder.0).is_none());
    }

    #[test]
    fn an_update_takes_the_installed_versions_place_and_deletes_its_files() {
        let folder = Folder::new("update");
        let shared = Shared::in_memory();
        let saved = std::cell::RefCell::new(Vec::new());
        let good = |_: &str, _: u64, _: u32| Ok(zip_of(&[("a.jar", b"fine", false)]));
        install_with(&shared, &folder.0, &bapp(5, BappKind::Java), &good, &saved).unwrap();
        // Another extension after it, and the user's own settings on it.
        crate::ext_host::with_host(&shared, |h| {
            h.extensions
                .push(crate::ext_host::LoadedExtension::new(Quiet));
            h.extensions[0].enabled = false;
            let key = crate::ext_host::extension_key(&h.extensions[0]);
            h.saved_data.insert(key, serde_json::json!({"k": 1}));
        });
        let standing = |serial| {
            let serials = installed_serials(&sources(&shared));
            Standing::of(&bapp(serial, BappKind::Java), serials.get(UUID).copied())
        };
        assert_eq!(standing(5), Standing::Installed);
        assert_eq!(standing(6), Standing::Update { installed: 5 });

        install_with(&shared, &folder.0, &bapp(6, BappKind::Java), &good, &saved).unwrap();
        assert_eq!(standing(6), Standing::Installed);
        crate::ext_host::with_host(&shared, |h| {
            assert_eq!(h.extensions.len(), 2);
            let first = &h.extensions[0];
            assert!(!first.enabled, "it stays switched off, in its place");
            let key = crate::ext_host::extension_key(first);
            assert_eq!(serial_of(&key), Some(6));
            assert_eq!(h.saved_data.len(), 1, "the data moved with it");
            assert_eq!(h.saved_data[&key]["k"], 1);
        });
        assert!(!folder.0.join(UUID).join("5").exists());
        assert!(folder.0.join(UUID).join("6").exists());
        assert_eq!(saved.borrow().last().unwrap().len(), 1);

        // Removed from the list: the clean-up leaves nothing of it.
        crate::ext_host::with_host(&shared, |h| h.extensions.clear());
        clean_up(&shared, &folder.0, "../other");
        clean_up(&shared, &folder.0, UUID);
        assert!(!folder.0.join(UUID).exists());
        assert!(folder.0.exists());
    }

    #[test]
    fn the_update_at_start_installs_what_is_newer_and_asks_for_nothing_else() {
        let folder = Folder::new("start-update");
        let shared = Shared::in_memory();
        let saved = std::cell::RefCell::new(Vec::new());
        let asked = std::cell::RefCell::new(Vec::new());
        // The store has build 5 of Alpha, and Beta, which is not installed.
        let list = [record(UUID, "Alpha", 1), record(&"c".repeat(32), "Beta", 1)].join("\n");
        let get = |url: &str, _: u64, _: u32| {
            asked.borrow_mut().push(url.to_string());
            Ok(if url == LIST_URL {
                list.clone().into_bytes()
            } else {
                zip_of(&[("a.jar", b"fine", false)])
            })
        };
        let save = |shared: &Shared| {
            saved.borrow_mut().push(sources(shared));
            Ok(())
        };
        let with = Install {
            store: Source {
                get: &get,
                dir: folder.0.clone(),
            },
            jython: &|_| Err("no Jython here".into()),
            start: &start,
            save: &save,
        };
        update_with(&shared, &with);
        assert!(asked.borrow().is_empty(), "nothing from the store is here");

        install(&shared, &bapp(4, BappKind::Java), &with).unwrap();
        asked.borrow_mut().clear();
        // The user is updating it right now: it is left to them.
        let busy = Busy::claim(&shared, UUID);
        update_with(&shared, &with);
        assert_eq!(*asked.borrow(), [LIST_URL]);
        drop(busy);
        for downloads in [1, 0] {
            asked.borrow_mut().clear();
            update_with(&shared, &with);
            assert_eq!(asked.borrow().len(), 1 + downloads, "{asked:?}");
            let serials = installed_serials(&sources(&shared));
            assert_eq!(serials, BTreeMap::from([(UUID.to_string(), Some(5))]));
        }
    }

    #[test]
    fn an_update_that_fails_leaves_the_installed_version_running() {
        let folder = Folder::new("failed-update");
        let shared = Shared::in_memory();
        let saved = std::cell::RefCell::new(Vec::new());
        let good = |_: &str, _: u64, _: u32| Ok(zip_of(&[("a.jar", b"fine", false)]));
        let broken = |_: &str, _: u64, _: u32| Ok(zip_of(&[("a.jar", b"broken", false)]));
        let offline = |_: &str, _: u64, _: u32| Err(StoreError::from("no route"));
        install_with(&shared, &folder.0, &bapp(5, BappKind::Java), &good, &saved).unwrap();
        let before = sources(&shared);
        let update = bapp(6, BappKind::Java);
        assert!(install_with(&shared, &folder.0, &update, &offline, &saved).is_err());
        assert_eq!(sources(&shared), before);
        let err = install_with(&shared, &folder.0, &update, &broken, &saved).unwrap_err();
        assert_eq!(err.0, "no entry class");
        assert_eq!(sources(&shared), before);
        assert!(Path::new(&before[0]).is_file());
        // Python without Jython stops before the download.
        let python = bapp(7, BappKind::Python);
        let err = install_with(&shared, &folder.0, &python, &good, &saved).unwrap_err();
        assert!(err.0.contains("Jython is needed"), "{err}");
        assert_eq!(saved.borrow().len(), 1, "only the first install is saved");
    }

    #[test]
    fn a_bapp_withdrawn_after_it_was_installed_is_reported() {
        let sep = std::path::MAIN_SEPARATOR;
        let installed = [format!("{sep}d{sep}bapps{sep}{UUID}{sep}5{sep}Alpha.bapp")];
        let mut b = bapp(5, BappKind::Java);
        assert!(installed_notes(std::slice::from_ref(&b), &installed).is_empty());
        b.serial = 6;
        let notes = installed_notes(std::slice::from_ref(&b), &installed);
        assert!(notes[0].contains("update of Alpha"), "{notes:?}");
        b.revoked = true;
        let notes = installed_notes(std::slice::from_ref(&b), &installed);
        assert!(notes[0].contains("withdrawn"), "{notes:?}");
        assert!(installed_notes(&[b], &[]).is_empty());
    }

    #[test]
    fn links_in_a_description_keep_their_address() {
        assert_eq!(
            html_to_text(
                "<p>See the <a class='x' HREF=\"https://a.test/Use?a=1&amp;b=2\">guide</a>.</p>\
                 <a href='https://a.test/'>https://a.test/</a> <a name=top>Top</a> \
                 <a href=\"javascript:x()\">Run</a>"
            ),
            "See the guide (https://a.test/Use?a=1&b=2).\nhttps://a.test/ Top Run"
        );
    }

    /// On any input the zip reader gives an error or files inside the
    /// folder, and never panics.
    #[test]
    fn damaged_bundles_never_panic_or_leave_the_folder() {
        let folder = Folder::new("damaged");
        let dest = folder.0.join("inside");
        let good = zip_of(&[
            ("dir/a.txt", b"hello hello hello hello", true),
            ("b.txt", b"plain", false),
        ]);
        let check = |zip: &[u8]| {
            if let Ok(files) = unzip(zip, &dest) {
                assert!(files.iter().all(|f| f.starts_with(&dest)), "{files:?}");
            }
            let _ = entry_point(zip);
        };
        for cut in 0..good.len() {
            check(&good[..cut]);
        }
        // Every byte set to the values that break counts, sizes and offsets.
        for at in 0..good.len() {
            for value in [0, 1, 0x7f, 0xff, good[at] ^ 1] {
                let mut bad = good.clone();
                bad[at] = value;
                check(&bad);
            }
        }
        // Random damage in several places, the same on every run.
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = |below: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % below as u64) as usize
        };
        for _ in 0..3_000 {
            let mut bad = good.clone();
            for _ in 0..=next(6) {
                let at = next(bad.len());
                bad[at] = next(256) as u8;
            }
            check(&bad);
        }
        for name in [
            "/etc/x",
            "../x",
            "a/../../x",
            "C:/x",
            "C:\\x",
            "\\\\host\\x",
            "a\0b",
        ] {
            assert!(
                unzip(&zip_of(&[(name, b"x", false)]), &dest).is_err(),
                "{name:?}"
            );
        }
        let outside: Vec<_> = std::fs::read_dir(&folder.0)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert!(outside.iter().all(|n| n == "inside"), "{outside:?}");
        // An unknown method, and a size the data does not have.
        let mut method = zip_of(&[("a", b"xyz", false)]);
        let central = method.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        method[central + 10] = 12;
        let err = unzip(&method, &dest).unwrap_err();
        assert!(err.0.contains("method 12"), "{err}");
        let mut size = zip_of(&[("a", b"xyz", true)]);
        let central = size.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        size[central + 24] = 200;
        assert!(unzip(&size, &dest).is_err());
    }
}
