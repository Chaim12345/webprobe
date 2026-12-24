//! Extensions > Custom scan checks as a managed library (#1007): BChecks
//! imported or created by the user, kept per user in `bchecks/` beside
//! the installed extensions, each with an enabled switch. The enabled ones
//! run in every audit, desktop and headless
//! ([`crate::scan_config::set_library_bchecks`]).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// The largest .bcheck the library takes: definitions are kilobytes.
pub const MAX_BCHECK_BYTES: u64 = 1_048_576;

/// A new check's text: a passive response check that does nothing until
/// it is edited.
pub const TEMPLATE: &str = r#"metadata:
    language: v2-beta
    name: "New check"
    description: "Describe what this check finds."
    author: ""
    tags: "custom"

given response then
    if {latest.response} matches "CHANGE-ME-TO-A-PATTERN" then
        report issue:
            severity: info
            confidence: tentative
            detail: "Describe the finding."
            remediation: "Describe the fix."
    end if
"#;

/// Why a library action did not happen.
#[derive(Debug)]
pub enum LibraryError {
    NoConfigDir,
    TooLarge,
    Io(std::io::Error),
    /// The definition does not parse; Burp refuses it at import too.
    Invalid(String),
    NotFound(String),
}

impl std::fmt::Display for LibraryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoConfigDir => f.write_str("no configuration folder"),
            Self::TooLarge => f.write_str("the file is over the 1 MiB limit"),
            Self::Io(e) => write!(f, "{e}"),
            Self::Invalid(m) => write!(f, "invalid BCheck: {m}"),
            Self::NotFound(n) => write!(f, "no BCheck {n} in the library"),
        }
    }
}

impl std::error::Error for LibraryError {}

impl From<std::io::Error> for LibraryError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// One library row: the file, its switch, and what its metadata says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LibraryEntry {
    pub file: String,
    pub enabled: bool,
    pub name: String,
    pub author: String,
    pub tags: Vec<String>,
    /// Why the file no longer parses (edited outside WebProbe); it does
    /// not run.
    pub error: Option<String>,
}

#[derive(Default, Serialize, Deserialize)]
struct Index {
    /// File name to enabled; a file missing here is enabled.
    #[serde(default)]
    enabled: std::collections::BTreeMap<String, bool>,
}

/// `bchecks/` in the configuration folder (`WEBPROBE_CONFIG_DIR`, else
/// WebProbe's own).
pub fn library_dir() -> Option<PathBuf> {
    if let Some(d) = std::env::var_os("WEBPROBE_CONFIG_DIR") {
        return Some(PathBuf::from(d).join("bchecks"));
    }
    crate::tls::default_ca_dir().map(|d| d.join("bchecks"))
}

/// The switches as they are on disk. The error is that of a file that is there
/// and cannot be read.
fn read_index(dir: &Path) -> Result<Index, std::io::Error> {
    match std::fs::read(dir.join("index.json")) {
        Ok(text) => Ok(serde_json::from_slice(&text)?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Index::default()),
        Err(e) => Err(e),
    }
}

/// The library's files, by name.
fn files_of(dir: &Path) -> Vec<String> {
    let mut files: Vec<String> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n.ends_with(".bcheck"))
        .collect();
    files.sort();
    files
}

/// The switches in force. When the index is damaged nobody knows which checks
/// were off, so all of them are, until they are switched on again.
fn index_of(dir: &Path) -> Index {
    read_index(dir).unwrap_or_else(|_| Index {
        enabled: files_of(dir).into_iter().map(|f| (f, false)).collect(),
    })
}

fn save_index(dir: &Path, index: &Index) -> Result<(), LibraryError> {
    std::fs::create_dir_all(dir)?;
    let text = serde_json::to_string_pretty(index).map_err(std::io::Error::other)?;
    crate::files::write_atomic(&dir.join("index.json"), text.as_bytes())?;
    Ok(())
}

fn parse_errors(src: &str) -> Result<crate::bcheck::Definition, LibraryError> {
    crate::bcheck::parse(src).map_err(|errs| {
        LibraryError::Invalid(
            errs.iter()
                .map(|e| format!("line {}: {}", e.line, e.message))
                .collect::<Vec<_>>()
                .join("; "),
        )
    })
}

/// The library's checks, by file name.
pub fn list(dir: &Path) -> Vec<LibraryEntry> {
    let index = index_of(dir);
    files_of(dir)
        .into_iter()
        .map(|file| {
            let enabled = index.enabled.get(&file).copied().unwrap_or(true);
            let src = std::fs::read_to_string(dir.join(&file)).unwrap_or_default();
            match parse_errors(&src) {
                Ok(def) => LibraryEntry {
                    file,
                    enabled,
                    name: def.metadata.name,
                    author: def.metadata.author.unwrap_or_default(),
                    tags: def.metadata.tags,
                    error: None,
                },
                Err(e) => LibraryEntry {
                    name: file.trim_end_matches(".bcheck").to_string(),
                    file,
                    enabled,
                    author: String::new(),
                    tags: Vec::new(),
                    error: Some(match e {
                        LibraryError::Invalid(m) => m,
                        other => other.to_string(),
                    }),
                },
            }
        })
        .collect()
}

/// A file name for a check called `name`, not yet used in `dir`.
fn free_name(dir: &Path, name: &str) -> String {
    let stem: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect::<String>()
        .trim_matches('-')
        .chars()
        .take(60)
        .collect();
    let stem = if stem.is_empty() {
        "check".to_string()
    } else {
        stem
    };
    let mut n = 1;
    loop {
        let file = if n == 1 {
            format!("{stem}.bcheck")
        } else {
            format!("{stem}-{n}.bcheck")
        };
        if !dir.join(&file).exists() {
            return file;
        }
        n += 1;
    }
}

/// Copy a .bcheck into the library, enabled. An invalid definition is
/// refused, as Burp refuses it.
pub fn import(dir: &Path, path: &Path) -> Result<String, LibraryError> {
    if std::fs::metadata(path)?.len() > MAX_BCHECK_BYTES {
        return Err(LibraryError::TooLarge);
    }
    let src = std::fs::read_to_string(path)?;
    let def = parse_errors(&src)?;
    write_new(dir, &def.metadata.name, &src)
}

/// Save a new check (New, or the editor's Save as new).
pub fn write_new(dir: &Path, name: &str, src: &str) -> Result<String, LibraryError> {
    std::fs::create_dir_all(dir)?;
    let file = free_name(dir, name);
    let mut index = index_of(dir);
    crate::files::write_atomic(&dir.join(&file), src.as_bytes())?;
    index.enabled.insert(file.clone(), true);
    save_index(dir, &index)?;
    Ok(file)
}

/// The text of one library check.
pub fn source(dir: &Path, file: &str) -> Result<String, LibraryError> {
    entry_path(dir, file).and_then(|p| Ok(std::fs::read_to_string(p)?))
}

/// Replace a check's text after the editor's Save. Refused when it does
/// not parse.
pub fn save(dir: &Path, file: &str, src: &str) -> Result<(), LibraryError> {
    parse_errors(src)?;
    crate::files::write_atomic(&entry_path(dir, file)?, src.as_bytes())?;
    Ok(())
}

fn entry_path(dir: &Path, file: &str) -> Result<PathBuf, LibraryError> {
    let ok = file.ends_with(".bcheck") && !file.contains(['/', '\\']) && !file.starts_with('.');
    let p = dir.join(file);
    if ok && p.is_file() {
        Ok(p)
    } else {
        Err(LibraryError::NotFound(file.to_string()))
    }
}

/// Switch one check on or off.
pub fn set_enabled(dir: &Path, file: &str, on: bool) -> Result<(), LibraryError> {
    entry_path(dir, file)?;
    let mut index = index_of(dir);
    index.enabled.insert(file.to_string(), on);
    save_index(dir, &index)
}

/// Delete one check from the library.
pub fn remove(dir: &Path, file: &str) -> Result<(), LibraryError> {
    crate::files::remove(&entry_path(dir, file)?)?;
    let mut index = index_of(dir);
    index.enabled.remove(file);
    save_index(dir, &index)
}

/// The sources of the enabled checks that parse.
pub fn enabled_sources(dir: &Path) -> Vec<String> {
    list(dir)
        .into_iter()
        .filter(|e| e.enabled && e.error.is_none())
        .filter_map(|e| std::fs::read_to_string(dir.join(&e.file)).ok())
        .collect()
}

/// Put the library's enabled checks in force for every audit (desktop
/// start, headless start, and after each library change).
pub fn install(shared: &crate::net::Shared, dir: Option<&Path>) {
    if let Some(e) = dir.and_then(|dir| read_index(dir).err()) {
        shared.log(&format!(
            "BChecks: the list of which checks are on cannot be read ({e}). They are all off until you switch them on again"
        ));
    }
    let sources = dir.map(enabled_sources).unwrap_or_default();
    crate::scan_config::set_library_bchecks(shared, sources);
}

/// Whether a row matches the Search box: name, author or a tag.
pub fn matches(entry: &LibraryEntry, query: &str) -> bool {
    let q = query.trim().to_lowercase();
    q.is_empty()
        || entry.name.to_lowercase().contains(&q)
        || entry.author.to_lowercase().contains(&q)
        || entry.tags.iter().any(|t| t.to_lowercase().contains(&q))
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEAK: &str = include_str!("../../engine/tests/fixtures/bchecks/passive.bcheck");

    fn temp_dir(tag: &str) -> PathBuf {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let d = std::env::temp_dir().join(format!(
            "wp-bclib-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn issue_names(shared: &crate::net::Shared) -> Vec<String> {
        let mut e = crate::net::HistEntry {
            host: "lab.local".into(),
            path: "/".into(),
            ..Default::default()
        };
        e.req_raw = b"GET / HTTP/1.1\r\nHost: lab.local\r\n\r\n".to_vec().into();
        e.resp_raw = Some(
            b"HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\nkey: AKIAIOSFODNN7EXAMPLE token=s3cr3t"
                .to_vec()
                .into(),
        );
        crate::scan::passive_check_for(shared, &e)
            .into_iter()
            .map(|i| i.name)
            .collect()
    }

    /// #1007 acceptance: import two BChecks, disable one, a scan runs only
    /// the enabled one; both remain after a restart.
    #[test]
    fn a_scan_runs_only_the_enabled_library_checks() {
        webprobe_active_checks::register();
        webprobe_passive_checks::register();
        let (src_dir, lib) = (temp_dir("src"), temp_dir("lib"));
        let second = LEAK
            .replace("Response-level (passive) check", "Token in response")
            .replace("AKIA[0-9A-Z]{16}", "token=[a-z0-9]+");
        std::fs::write(src_dir.join("a.bcheck"), LEAK).unwrap();
        std::fs::write(src_dir.join("b.bcheck"), &second).unwrap();
        let a = import(&lib, &src_dir.join("a.bcheck")).unwrap();
        let b = import(&lib, &src_dir.join("b.bcheck")).unwrap();
        assert_ne!(a, b);
        set_enabled(&lib, &b, false).unwrap();

        let shared = crate::net::Shared::in_memory();
        install(&shared, Some(&lib));
        let names = issue_names(&shared);
        assert!(
            names.iter().any(|n| n == "Response-level (passive) check"),
            "{names:?}"
        );
        assert!(!names.iter().any(|n| n == "Token in response"), "{names:?}");

        // A restart reads the same library: both checks, one switched off.
        let rows = list(&lib);
        assert_eq!(rows.len(), 2);
        assert_eq!(
            rows.iter()
                .map(|r| (r.name.as_str(), r.enabled))
                .collect::<Vec<_>>(),
            [
                ("Response-level (passive) check", true),
                ("Token in response", false)
            ]
        );
        assert_eq!(rows[0].tags, ["passive"]);
        let _ = (
            std::fs::remove_dir_all(src_dir),
            std::fs::remove_dir_all(lib),
        );
    }

    /// A damaged index switches no check on that was off (#1801).
    #[test]
    fn a_damaged_index_keeps_every_check_off() {
        let lib = temp_dir("damaged");
        let on = write_new(&lib, "One", TEMPLATE).unwrap();
        let off = write_new(&lib, "Two", TEMPLATE).unwrap();
        set_enabled(&lib, &off, false).unwrap();
        std::fs::write(lib.join("index.json"), "{\"enabled\": {").unwrap();
        assert!(list(&lib).iter().all(|e| !e.enabled));
        assert!(enabled_sources(&lib).is_empty());
        let shared = crate::net::Shared::in_memory();
        install(&shared, Some(&lib));
        assert!((shared.events.lock().iter()).any(|e| format!("{e:?}").contains("cannot be read")));
        // The first change writes a good one, and the rest stays off.
        set_enabled(&lib, &on, true).unwrap();
        let state: Vec<_> = list(&lib)
            .into_iter()
            .map(|e| (e.file, e.enabled))
            .collect();
        assert_eq!(state, [(on, true), (off, false)]);
        std::fs::remove_dir_all(lib).unwrap();
    }

    #[test]
    fn invalid_checks_are_refused_and_new_uses_a_valid_template() {
        let (src_dir, lib) = (temp_dir("src"), temp_dir("lib"));
        std::fs::write(src_dir.join("bad.bcheck"), "metadata:\n nonsense").unwrap();
        assert!(matches!(
            import(&lib, &src_dir.join("bad.bcheck")),
            Err(LibraryError::Invalid(_))
        ));
        assert!(list(&lib).is_empty());
        let file = write_new(&lib, "New check", TEMPLATE).unwrap();
        let rows = list(&lib);
        assert_eq!(rows.len(), 1);
        assert!(rows[0].error.is_none(), "{:?}", rows[0].error);
        assert!(save(&lib, &file, "not a bcheck").is_err());
        assert_eq!(source(&lib, &file).unwrap(), TEMPLATE);
        assert!(source(&lib, "../index.json").is_err());
        remove(&lib, &file).unwrap();
        assert!(list(&lib).is_empty());
        assert!(matches(&rows[0], "custom") && !matches(&rows[0], "zzz"));
        let _ = (
            std::fs::remove_dir_all(src_dir),
            std::fs::remove_dir_all(lib),
        );
    }
}
