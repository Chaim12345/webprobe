//! R-16 library interchange. Importing a script never compiles or runs it.
use serde::{Deserialize, Serialize};

pub const MAX_FILE_BYTES: usize = 256 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Function {
    #[serde(rename = "VIEW_FILTER")]
    ViewFilter,
    #[serde(rename = "CUSTOM_COLUMN")]
    CustomColumn,
    /// S-03: a passive scan check, run once per audited exchange.
    #[serde(rename = "SCAN_CHECK_PASSIVE_PER_REQUEST")]
    ScanCheckPassive,
    /// S-03: an active scan check, run once per insertion point.
    #[serde(rename = "SCAN_CHECK_ACTIVE_PER_INSERTION_POINT")]
    ScanCheckActive,
    /// S-03: an active scan check, run once per audited request.
    #[serde(rename = "SCAN_CHECK_ACTIVE_PER_REQUEST")]
    ScanCheckActivePerRequest,
    /// #1205: a Repeater custom action, run on demand against the selected
    /// message; what it logs is its output.
    #[serde(rename = "CUSTOM_ACTION")]
    CustomAction,
}
impl Function {
    pub fn kind(self) -> crate::bambda::Kind {
        match self {
            Self::ViewFilter => crate::bambda::Kind::Filter,
            Self::CustomColumn => crate::bambda::Kind::Column,
            Self::CustomAction => crate::bambda::Kind::CustomAction,
            // An active check is not run by the one-shot runner (see
            // `bambda_active`); callers ask `is_active` first.
            Self::ScanCheckPassive | Self::ScanCheckActive | Self::ScanCheckActivePerRequest => {
                crate::bambda::Kind::PassiveCheck
            }
        }
    }
    /// A scan check that sends requests during a scan.
    pub fn is_active(self) -> bool {
        matches!(
            self,
            Self::ScanCheckActive | Self::ScanCheckActivePerRequest
        )
    }
    /// Where Burp files a script of this function.
    pub fn location(self) -> Location {
        if self.is_scan_check() {
            Location::Scanner
        } else if self == Self::CustomAction {
            Location::Repeater
        } else {
            Location::ProxyHttpHistory
        }
    }
    /// Every location Burp files a script of this function under. A view
    /// filter or a custom column belongs to one table.
    pub fn locations(self) -> &'static [Location] {
        match self {
            Self::ViewFilter => &[
                Location::ProxyHttpHistory,
                Location::ProxyWebsocket,
                Location::Logger,
                Location::Sitemap,
            ],
            Self::CustomColumn => &[
                Location::ProxyHttpHistory,
                Location::ProxyWebsocket,
                Location::Logger,
            ],
            Self::CustomAction => &[Location::Repeater],
            _ => &[Location::Scanner],
        }
    }
    /// Any kind of scan check.
    pub fn is_scan_check(self) -> bool {
        self == Self::ScanCheckPassive || self.is_active()
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::ViewFilter => "View filter",
            Self::CustomColumn => "Custom column",
            Self::ScanCheckPassive => "Passive scan check",
            Self::ScanCheckActive => "Active scan check (per insertion point)",
            Self::ScanCheckActivePerRequest => "Active scan check (per request)",
            Self::CustomAction => "Custom action",
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Location {
    #[serde(rename = "PROXY_HTTP_HISTORY")]
    ProxyHttpHistory,
    /// Where Burp files scan-check Bambdas.
    #[serde(rename = "SCANNER")]
    Scanner,
    /// Where Burp files custom actions (#1205).
    #[serde(rename = "REPEATER")]
    Repeater,
    /// The Target site map's filter: the script gets `node`
    /// (`SiteMapNode`), not `requestResponse`.
    #[serde(rename = "SITEMAP")]
    Sitemap,
    #[serde(rename = "LOGGER")]
    Logger,
    #[serde(rename = "PROXY_WEBSOCKET")]
    ProxyWebsocket,
}

impl Location {
    pub fn label(self) -> &'static str {
        match self {
            Self::ProxyHttpHistory => "HTTP history",
            Self::Scanner => "Scanner",
            Self::Repeater => "Repeater",
            Self::Sitemap => "Site map",
            Self::Logger => "Logger",
            Self::ProxyWebsocket => "WebSockets history",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Script {
    pub id: String,
    pub name: String,
    pub function: Function,
    pub location: Location,
    pub source: String,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("Invalid .bambda YAML: {0}")]
    Yaml(#[from] yaml_serde::Error),
    #[error("Invalid script: {0}")]
    Invalid(&'static str),
    #[error("Library I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("A script with this id already exists. Confirm replacement first.")]
    Conflict,
    #[error("Export destination already exists. Choose a new path.")]
    ExportExists,
}

impl Script {
    pub fn new(name: String, function: Function, source: String) -> Self {
        use rand::RngCore;
        let mut id = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut id);
        id[6] = (id[6] & 0x0f) | 0x40;
        id[8] = (id[8] & 0x3f) | 0x80;
        let hex: String = id.iter().map(|b| format!("{b:02x}")).collect();
        Self {
            id: format!(
                "{}-{}-{}-{}-{}",
                &hex[..8],
                &hex[8..12],
                &hex[12..16],
                &hex[16..20],
                &hex[20..]
            ),
            name,
            function,
            location: Location::ProxyHttpHistory,
            source,
        }
    }
    fn validate(&self) -> Result<(), Error> {
        if self.id.len() != 36
            || !self.id.bytes().enumerate().all(|(i, b)| {
                if [8, 13, 18, 23].contains(&i) {
                    b == b'-'
                } else {
                    b.is_ascii_hexdigit()
                }
            })
        {
            return Err(Error::Invalid("id must be a UUID"));
        }
        if self.name.trim().is_empty() || self.name.chars().count() > 200 {
            return Err(Error::Invalid("name must have 1-200 characters"));
        }
        if self.source.trim().is_empty() || self.source.len() > 128 * 1024 {
            return Err(Error::Invalid("source must have 1-131072 bytes"));
        }
        Ok(())
    }
    pub fn from_yaml(text: &str) -> Result<Self, Error> {
        if text.len() > MAX_FILE_BYTES {
            return Err(Error::Invalid("file exceeds 256 KiB"));
        }
        let script: Self = yaml_serde::from_str(text)?;
        script.validate()?;
        Ok(script)
    }
    pub fn to_yaml(&self) -> Result<String, Error> {
        self.validate()?;
        let yaml = yaml_serde::to_string(self)?;
        if yaml.len() > MAX_FILE_BYTES {
            return Err(Error::Invalid("serialized file exceeds 256 KiB"));
        }
        Ok(yaml)
    }
}

/// What Burp 2026.7.1 reports for a Bambda file an extension imports
/// (`importBambda`; burp.Zsue, burp.Zch9, burp.Zbgj): text that is not a
/// YAML mapping is read as a script whose source is the whole text, then
/// each blank or missing required field is named, in Burp's order. A
/// function or location that is not one of the known values counts as
/// missing. Empty when every field is present.
pub fn import_field_errors(text: &str) -> Vec<String> {
    let parsed = yaml_serde::from_str::<yaml_serde::Value>(text).ok();
    let map = parsed.as_ref().filter(|v| v.as_mapping().is_some());
    let field = |key: &str| -> Option<String> {
        match map?.get(key)? {
            yaml_serde::Value::String(s) => Some(s.clone()),
            yaml_serde::Value::Number(n) => Some(n.to_string()),
            yaml_serde::Value::Bool(b) => Some(b.to_string()),
            _ => None,
        }
    };
    let blank = |v: &Option<String>| v.as_deref().is_none_or(|s| s.trim().is_empty());
    let source = if map.is_some() {
        field("source")
    } else {
        Some(text.to_string())
    };
    let function = field("function")
        .and_then(|f| yaml_serde::from_value::<Function>(yaml_serde::Value::String(f)).ok());
    let location = field("location")
        .and_then(|l| yaml_serde::from_value::<Location>(yaml_serde::Value::String(l)).ok());
    let mut errors = Vec::new();
    if blank(&field("id")) {
        errors.push("id is required".to_string());
    }
    if blank(&field("name")) {
        errors.push("name is required".to_string());
    }
    if blank(&source) {
        errors.push("source is required".to_string());
    }
    if function.is_none() {
        errors.push("function is required".to_string());
    }
    if location.is_none() {
        errors.push("location is required".to_string());
    }
    errors
}

#[derive(Default, Debug)]
pub struct LoadReport {
    pub scripts: Vec<Script>,
    pub errors: Vec<String>,
}

pub struct Store {
    dir: std::path::PathBuf,
}
impl Store {
    pub fn new(dir: std::path::PathBuf) -> Self {
        Self { dir }
    }
    pub fn directory(&self) -> &std::path::Path {
        &self.dir
    }
    pub fn load(&self) -> Result<LoadReport, Error> {
        let entries = match std::fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(LoadReport::default()),
            Err(e) => return Err(e.into()),
        };
        let mut report = LoadReport::default();
        for entry in entries {
            let entry = entry?;
            if !entry.file_type()?.is_file()
                || entry.path().extension().is_none_or(|e| e != "bambda")
            {
                continue;
            }
            if report.scripts.len() + report.errors.len() >= 1000 {
                report
                    .errors
                    .push("Only the first 1000 library files were loaded.".into());
                break;
            }
            let result = Script::load(&entry.path());
            match result {
                Ok(script)
                    if entry.path().file_stem().and_then(|s| s.to_str())
                        == Some(script.id.as_str()) =>
                {
                    report.scripts.push(script)
                }
                Ok(_) => report.errors.push(format!(
                    "{}: file name does not match script id",
                    entry.path().display()
                )),
                Err(e) => report
                    .errors
                    .push(format!("{}: {e}", entry.path().display())),
            }
        }
        report.scripts.sort_by(|a, b| {
            a.name
                .to_lowercase()
                .cmp(&b.name.to_lowercase())
                .then(a.id.cmp(&b.id))
        });
        Ok(report)
    }
    /// Atomic store. An existing id is never replaced unless overwrite is true.
    pub fn save(&self, script: &Script, overwrite: bool) -> Result<(), Error> {
        let yaml = script.to_yaml()?;
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&self.dir)?;
        let destination = self.dir.join(format!("{}.bambda", script.id));
        regular_if_exists(&destination)?;
        atomic_write(&destination, yaml.as_bytes(), overwrite)
    }
    /// When the script's library file was last written (Burp's "Date last
    /// modified"); None when it is not saved or cannot be read (#1008).
    pub fn modified(&self, script: &Script) -> Option<std::time::SystemTime> {
        std::fs::metadata(self.dir.join(format!("{}.bambda", script.id)))
            .and_then(|m| m.modified())
            .ok()
    }
    /// Burp's Import: read a .bambda file and save it into the library as
    /// it is (never run). A script whose id is already saved is refused
    /// with [`Error::Conflict`]; nothing is replaced (#1008).
    pub fn import(&self, path: &std::path::Path) -> Result<Script, Error> {
        let script = Script::load(path)?;
        self.save(&script, false)?;
        Ok(script)
    }
    pub fn delete(&self, script: &Script) -> Result<(), Error> {
        script.validate()?;
        let path = self.dir.join(format!("{}.bambda", script.id));
        regular_if_exists(&path)?;
        std::fs::remove_file(path)?;
        Ok(())
    }
}
/// A script's source as a fixed-length fingerprint (SHA-256, hex). Trust
/// in a scan check is recorded against it, so an edit withdraws the trust.
pub fn fingerprint(source: &str) -> String {
    use sha2::Digest;
    webprobe_support::util::hex_encode(&sha2::Sha256::digest(source.as_bytes()))
}

/// S-03: which saved scan checks run automatically after a scan.
///
/// Running a check runs its Java with the user's file and network access,
/// so it only happens for a script the user enabled, and only while its
/// source is the one they enabled: `enabled-checks.json` in the library
/// directory maps a script id to the fingerprint of that source.
impl Store {
    /// The library in WebProbe's data directory, which every entry point
    /// shares.
    pub fn default_store() -> Self {
        Self::new(
            webprobe_support::paths::Lookup::process()
                .data_dir()
                .join("bambda-library"),
        )
    }

    fn trust_path(&self) -> std::path::PathBuf {
        self.dir.join("enabled-checks.json")
    }

    fn trust(&self) -> std::collections::BTreeMap<String, String> {
        webprobe_support::util::read_text_file_capped(&self.trust_path(), MAX_FILE_BYTES)
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default()
    }

    /// Whether `script` is enabled as written now.
    pub fn is_enabled(&self, script: &Script) -> bool {
        self.trust().get(&script.id) == Some(&fingerprint(&script.source))
    }

    /// Enable `script` as written now, or disable it.
    pub fn set_enabled(&self, script: &Script, on: bool) -> Result<(), Error> {
        script.validate()?;
        let mut trust = self.trust();
        if on {
            trust.insert(script.id.clone(), fingerprint(&script.source));
        } else {
            trust.remove(&script.id);
        }
        let json = serde_json::to_vec_pretty(&trust).map_err(std::io::Error::other)?;
        std::fs::create_dir_all(&self.dir)?;
        atomic_write(&self.trust_path(), &json, true)
    }

    /// The saved passive scan checks that are enabled as saved.
    pub fn enabled_passive_checks(&self) -> Vec<Script> {
        self.enabled_checks(|f| f == Function::ScanCheckPassive)
    }

    /// The saved active scan checks that are enabled as saved.
    pub fn enabled_active_checks(&self) -> Vec<Script> {
        self.enabled_checks(Function::is_active)
    }

    fn enabled_checks(&self, wanted: impl Fn(Function) -> bool) -> Vec<Script> {
        let trust = self.trust();
        if trust.is_empty() {
            return Vec::new();
        }
        self.load()
            .map(|report| report.scripts)
            .unwrap_or_default()
            .into_iter()
            .filter(|s| wanted(s.function) && trust.get(&s.id) == Some(&fingerprint(&s.source)))
            .collect()
    }
}

impl Script {
    pub fn load(path: &std::path::Path) -> Result<Self, Error> {
        regular_if_exists(path)?;
        let text = webprobe_support::util::read_text_file_capped(path, MAX_FILE_BYTES)?;
        Self::from_yaml(&text)
    }
    /// Export never replaces an existing destination silently.
    pub fn export(&self, path: &std::path::Path) -> Result<(), Error> {
        regular_if_exists(path)?;
        match atomic_write(path, self.to_yaml()?.as_bytes(), false) {
            Err(Error::Conflict) => Err(Error::ExportExists),
            other => other,
        }
    }
}

fn atomic_write(destination: &std::path::Path, bytes: &[u8], overwrite: bool) -> Result<(), Error> {
    use std::io::Write;
    let parent = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let temp = parent.join(format!(
        ".write-{}-{:016x}",
        std::process::id(),
        rand::random::<u64>()
    ));
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let cleanup = Cleanup(temp);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&cleanup.0)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    if overwrite {
        std::fs::rename(&cleanup.0, destination)?;
    } else {
        match std::fs::hard_link(&cleanup.0, destination) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Err(Error::Conflict),
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

// Reject devices, FIFOs, sockets, directories and symlinks before opening a
// caller-selected path. This is not a defense against a local filesystem race.
fn regular_if_exists(path: &std::path::Path) -> Result<bool, Error> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => Ok(true),
        Ok(_) => Err(Error::Invalid(
            "path must be a regular file, not a device, pipe, directory or symlink",
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod import_tests {
    /// #1008 acceptance: two saved scripts are two rows; Import of a
    /// .bambda file adds a row; importing it again replaces nothing.
    #[test]
    fn import_adds_a_saved_script_and_never_replaces() {
        let root = std::env::temp_dir().join(format!("wp-bambda-import-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let store = super::Store::new(root.join("lib"));
        for name in ["first", "second"] {
            let script = super::Script::new(
                name.into(),
                super::Function::ViewFilter,
                "return true;".into(),
            );
            store.save(&script, false).unwrap();
        }
        assert_eq!(store.load().unwrap().scripts.len(), 2);
        let outside = super::Script::new(
            "third".into(),
            super::Function::CustomColumn,
            "return \"\";".into(),
        );
        std::fs::create_dir_all(&root).unwrap();
        let file = root.join("third.bambda");
        outside.export(&file).unwrap();
        let imported = store.import(&file).unwrap();
        assert_eq!(imported.id, outside.id);
        assert_eq!(store.load().unwrap().scripts.len(), 3);
        assert!(store.modified(&imported).is_some());
        assert!(matches!(store.import(&file), Err(super::Error::Conflict)));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// #1205: a custom action is filed under Repeater, in Burp's YAML names.
    #[test]
    fn a_custom_action_round_trips_as_burp_writes_it() {
        assert_eq!(
            serde_json::to_value(super::Function::CustomAction).unwrap(),
            "CUSTOM_ACTION"
        );
        assert_eq!(
            serde_json::to_value(super::Location::Repeater).unwrap(),
            "REPEATER"
        );
        assert_eq!(
            super::Function::CustomAction.location(),
            super::Location::Repeater
        );
        assert_eq!(
            super::Function::ScanCheckActive.location(),
            super::Location::Scanner
        );
        assert_eq!(
            super::Function::ViewFilter.location(),
            super::Location::ProxyHttpHistory
        );
    }

    /// A view filter is filed under one table; Burp's site map, Logger
    /// and WebSocket locations load, and each function keeps to its own.
    #[test]
    fn a_site_map_filter_loads_as_burp_writes_it() {
        let yaml = "id: 0f8fad5b-d9cb-469f-a165-70867728950e\nname: Errors\nfunction: VIEW_FILTER\nlocation: SITEMAP\nsource: return node.url().contains(\"x\");\n";
        let script = super::Script::from_yaml(yaml).unwrap();
        assert_eq!(script.location, super::Location::Sitemap);
        assert!(super::import_field_errors(yaml).is_empty());
        assert!(script.to_yaml().unwrap().contains("location: SITEMAP"));
        for (name, location) in [
            ("LOGGER", super::Location::Logger),
            ("PROXY_WEBSOCKET", super::Location::ProxyWebsocket),
        ] {
            assert_eq!(serde_json::to_value(location).unwrap(), name);
        }
        assert!(
            super::Function::ViewFilter
                .locations()
                .contains(&super::Location::Sitemap)
        );
        assert!(
            !super::Function::CustomColumn
                .locations()
                .contains(&super::Location::Sitemap)
        );
        for function in [
            super::Function::ViewFilter,
            super::Function::CustomColumn,
            super::Function::ScanCheckPassive,
            super::Function::ScanCheckActive,
            super::Function::CustomAction,
        ] {
            assert!(function.locations().contains(&function.location()));
        }
    }
}
