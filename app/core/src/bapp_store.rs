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

use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::net::Shared;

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
    pub download_url: String,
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

    /// The rating as stars, 0 to 5.
    pub fn stars(&self) -> f32 {
        self.rating.min(500) as f32 / 100.0
    }

    /// Whether WebProbe can load it: Java always; Python with a Jython JAR
    /// (Extensions > Extension settings); Ruby not at all.
    pub fn can_load(&self) -> Result<(), String> {
        if self.revoked {
            return Err("PortSwigger has withdrawn this BApp.".into());
        }
        match self.kind {
            // With no Jython JAR set, Install fetches one first (ensure_jython).
            BappKind::Java | BappKind::Python => Ok(()),
            BappKind::Ruby => Err("Ruby (JRuby) BApps are not supported.".into()),
            BappKind::Other(code) => Err(format!("Unknown BApp type {code}.")),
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
        download_url: get("DownloadUrl"),
        uuid,
    })
}

/// HTML to readable text: tags dropped (block ends become line breaks, list
/// items bullets), the common entities decoded, blank runs collapsed.
pub fn html_to_text(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut rest = html;
    while let Some(i) = rest.find('<') {
        out.push_str(&rest[..i]);
        let Some(j) = rest[i..].find('>') else {
            rest = "";
            break;
        };
        let tag = rest[i + 1..i + j].trim().to_ascii_lowercase();
        let name = tag
            .trim_start_matches('/')
            .split([' ', '/'])
            .next()
            .unwrap_or("");
        match name {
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

fn list_cache() -> PathBuf {
    store_dir().join("currentlist.txt")
}

/// The list fetched last time, and when, if there is one.
pub fn load_cached() -> Option<(Vec<Bapp>, std::time::SystemTime)> {
    let path = list_cache();
    let when = std::fs::metadata(&path).and_then(|m| m.modified()).ok()?;
    let text = std::fs::read_to_string(&path).ok()?;
    let list = parse_list(&text);
    (!list.is_empty()).then_some((list, when))
}

/// Fetch the store's list (and keep it for next time). Logged.
pub fn fetch(shared: &Shared) -> Result<Vec<Bapp>, String> {
    shared.log(&format!("BApp Store: fetching the list from {LIST_URL}"));
    let result = curl_get(LIST_URL, 32 << 20, 60).and_then(|bytes| {
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let list = parse_list(&text);
        if list.is_empty() {
            return Err("the store answered, but with no BApps in its list".to_string());
        }
        let _ = std::fs::create_dir_all(store_dir());
        let _ = std::fs::write(list_cache(), text.as_bytes());
        Ok(list)
    });
    match &result {
        Ok(list) => shared.log(&format!("BApp Store: {} BApps in the store", list.len())),
        Err(e) => shared.log(&format!("BApp Store: could not fetch the list: {e}")),
    }
    result
}

/// GET `url` with curl: TLS verified, redirects followed, at most
/// `max_bytes`, within `secs` seconds.
fn curl_get(url: &str, max_bytes: u64, secs: u32) -> Result<Vec<u8>, String> {
    let out = std::process::Command::new("curl")
        .args([
            "--silent",
            "--show-error",
            "--fail",
            "--location",
            "--proto",
            "=https",
        ])
        .args(["--max-time", &secs.to_string()])
        .args(["--max-filesize", &max_bytes.to_string()])
        .arg("--")
        .arg(url)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                "curl is not installed; the BApp Store needs it to download".to_string()
            } else {
                format!("could not run curl: {e}")
            }
        })?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(err.trim().trim_start_matches("curl: ").to_string());
    }
    Ok(out.stdout)
}

/// The directory a BApp's bundle goes in.
fn bapp_dir(b: &Bapp) -> PathBuf {
    store_dir().join(&b.uuid).join(b.serial.to_string())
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
/// script unpacked from it for Python.
pub fn download(shared: &Shared, b: &Bapp) -> Result<crate::ext_store::Installed, String> {
    let url = format!(
        "https://portswigger.net/bappstore/bapps/download/{}/{}",
        b.uuid, b.serial
    );
    shared.log(&format!(
        "BApp Store: downloading {} {} from {url}",
        b.name, b.version
    ));
    let bytes = curl_get(&url, 256 << 20, 300)?;
    if !bytes.starts_with(b"PK\x03\x04") {
        return Err("the download is not a BApp bundle (not a zip file)".into());
    }
    let dir = bapp_dir(b);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let bundle = dir.join(format!("{}.bapp", file_safe(&b.name)));
    std::fs::write(&bundle, &bytes).map_err(|e| format!("{}: {e}", bundle.display()))?;
    shared.log(&format!(
        "BApp Store: downloaded {} ({} KB) to {}",
        b.name,
        bytes.len() / 1024,
        bundle.display()
    ));
    let source = match b.kind {
        BappKind::Python => {
            let files = unzip(&bytes, &dir.join("files"))?;
            let entry = entry_point(&bytes)
                .and_then(|e| files.iter().find(|f| f.ends_with(&e)).cloned())
                .or_else(|| {
                    files
                        .iter()
                        .find(|f| f.extension().is_some_and(|x| x == "py"))
                        .cloned()
                })
                .ok_or("the bundle has no Python entry point")?;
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

/// Whether a Jython standalone JAR is set (or given by WEBPROBE_JYTHON_JAR)
/// and present.
pub fn jython_ready() -> bool {
    crate::ext_store::load_ext_settings()
        .python_env()
        .jython_jar
        .is_some_and(|p| p.is_file())
}

/// The Jython standalone JAR Python BApps run on: the one set under
/// Extension settings, else Jython from Maven Central, checked against the
/// SHA-1 Maven publishes beside it, kept in the store folder and saved as
/// the setting.
pub fn ensure_jython(shared: &Shared) -> Result<PathBuf, String> {
    let mut settings = crate::ext_store::load_ext_settings();
    if let Some(jar) = settings.python_env().jython_jar.filter(|p| p.is_file()) {
        return Ok(jar);
    }
    let v = JYTHON_VERSION;
    let jar = store_dir().join(format!("jython-standalone-{v}.jar"));
    if !jar.is_file() {
        let url = format!(
            "https://repo1.maven.org/maven2/org/python/jython-standalone/{v}/jython-standalone-{v}.jar"
        );
        shared.log(&format!(
            "BApp Store: downloading Jython {v} for Python BApps from {url}"
        ));
        let bytes = curl_get(&url, 128 << 20, 600)?;
        let want = curl_get(&format!("{url}.sha1"), 4096, 60)?;
        let want = String::from_utf8_lossy(&want)
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        let got = sha1_hex(&bytes);
        if want.len() != 40 || want != got || !bytes.starts_with(b"PK\x03\x04") {
            return Err(format!(
                "the Jython download did not match its checksum ({got})"
            ));
        }
        std::fs::create_dir_all(store_dir()).map_err(|e| e.to_string())?;
        let part = jar.with_extension("jar.part");
        std::fs::write(&part, &bytes).map_err(|e| format!("{}: {e}", part.display()))?;
        std::fs::rename(&part, &jar).map_err(|e| format!("{}: {e}", jar.display()))?;
        shared.log(&format!(
            "BApp Store: Jython {v} saved to {} ({} KB)",
            jar.display(),
            bytes.len() / 1024
        ));
    }
    settings.jython_jar = jar.to_string_lossy().into_owned();
    crate::ext_store::save_ext_settings(&settings)
        .map_err(|e| format!("could not save the Jython setting: {e}"))?;
    Ok(jar)
}

fn sha1_hex(bytes: &[u8]) -> String {
    use sha1::Digest as _;
    sha1::Sha1::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Download, then load in the background and add it to the saved extension
/// list. `done` gets the loaded extension's name or the reason it failed.
pub fn install_in_background(
    shared: &Arc<Shared>,
    b: Bapp,
    done: impl FnOnce(Result<String, String>) + Send + 'static,
) {
    let shared = Arc::clone(shared);
    crate::util::spawn_contained("bapp_install", move || {
        if b.kind == BappKind::Python
            && let Err(e) = ensure_jython(&shared)
        {
            shared.log(&format!(
                "BApp Store: could not install {}: Jython: {e}",
                b.name
            ));
            shared.wake();
            done(Err(format!(
                "Jython is needed and could not be set up: {e}"
            )));
            return;
        }
        let item = match download(&shared, &b) {
            Ok(item) => item,
            Err(e) => {
                shared.log(&format!("BApp Store: could not install {}: {e}", b.name));
                shared.wake();
                done(Err(e));
                return;
            }
        };
        let name = b.name.clone();
        let sh = Arc::clone(&shared);
        crate::ext_store::start_in_background(&shared, item, move |res| {
            match &res {
                Ok(loaded) => {
                    if let Err(e) = crate::ext_store::save(&crate::ext_store::current(&sh)) {
                        sh.log(&format!("Could not save the extension list: {e}"));
                    }
                    sh.log(&format!(
                        "BApp Store: installed {name} (loaded as {loaded})"
                    ));
                }
                Err(e) => sh.log(&format!(
                    "BApp Store: {name} was downloaded but did not load: {e}"
                )),
            }
            done(res);
        });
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
fn zip_entries(zip: &[u8]) -> Result<Vec<ZipEntry>, String> {
    let bad = || "the bundle is not a readable zip file".to_string();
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
fn read_entry(zip: &[u8], e: &ZipEntry) -> Result<Vec<u8>, String> {
    let bad = || format!("{}: unreadable in the bundle", e.name);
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
        0 => Ok(data.to_vec()),
        8 => {
            use std::io::Read as _;
            let mut out = Vec::with_capacity(e.size.min(64 << 20));
            flate2::read::DeflateDecoder::new(data)
                .take(64 << 20)
                .read_to_end(&mut out)
                .map_err(|_| bad())?;
            Ok(out)
        }
        _ => Err(format!(
            "{}: compression method {} is not supported",
            e.name, e.method
        )),
    }
}

/// Unpack a zip into `dest`; returns the files written. Entries that would
/// land outside `dest` are refused.
fn unzip(zip: &[u8], dest: &Path) -> Result<Vec<PathBuf>, String> {
    let mut files = Vec::new();
    let mut total = 0usize;
    for e in zip_entries(zip)? {
        if e.name.ends_with('/') {
            continue;
        }
        let rel = Path::new(&e.name);
        if rel.is_absolute()
            || rel
                .components()
                .any(|c| !matches!(c, std::path::Component::Normal(_)))
        {
            return Err(format!(
                "{}: the bundle names a file outside its folder",
                e.name
            ));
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
}
