//! Installed extensions, remembered across runs like Burp's extension list
//! (user-level, not per project): what to load, in order, and whether it is
//! enabled. Loading happens on a background thread so a slow JVM or a
//! misbehaving extension never stalls start-up or the UI.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;

use crate::ext_host::LoadedExtension;
use crate::net::Shared;
use webprobe_support::ext::ProxyHooks as _;

pub use webprobe_support::ext::{Installed, Kind};

/// Per-call deadline for process extensions.
pub const HOOK_TIMEOUT: Duration = Duration::from_secs(2);

pub fn store_file() -> Option<PathBuf> {
    if let Some(d) = std::env::var_os("WEBPROBE_CONFIG_DIR") {
        return Some(PathBuf::from(d).join("extensions.json"));
    }
    crate::tls::default_ca_dir().map(|d| d.join("extensions.json"))
}

pub fn load() -> Vec<Installed> {
    store_file().map(|f| load_from(&f)).unwrap_or_default()
}

/// Why the list of installed extensions could not be saved.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    #[error("no config directory")]
    NoConfigDir,
    /// The directory or file could not be written.
    #[error("{0}")]
    Io(String),
    /// The list could not be encoded.
    #[error("{0}")]
    Encode(String),
}

/// Why an extension did not start.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum StartError {
    /// The Java sidecar did not load the extension.
    #[error("{0}")]
    Java(crate::ext_host::SidecarError),
    /// The process extension did not start or register.
    #[error(transparent)]
    Process(#[from] crate::ext_process::ProcessError),
    #[error("empty command")]
    EmptyCommand,
}

/// Callers that still carry errors as text keep working with `?`.
impl From<StartError> for String {
    fn from(e: StartError) -> String {
        e.to_string()
    }
}

pub fn save(list: &[Installed]) -> Result<(), StoreError> {
    save_to(&store_file().ok_or(StoreError::NoConfigDir)?, list)
}

pub fn load_from(f: &std::path::Path) -> Vec<Installed> {
    crate::util::read_text_file_capped(f, crate::util::MAX_TEXT_FILE_BYTES)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

pub fn save_to(f: &std::path::Path, list: &[Installed]) -> Result<(), StoreError> {
    if let Some(d) = f.parent() {
        std::fs::create_dir_all(d).map_err(|e| StoreError::Io(e.to_string()))?;
    }
    let json = serde_json::to_vec_pretty(list).map_err(|e| StoreError::Encode(e.to_string()))?;
    std::fs::write(f, json).map_err(|e| StoreError::Io(format!("{}: {e}", f.display())))
}

/// Split a command line into words: whitespace separates, single or double
/// quotes group, a backslash escapes the next character outside single quotes.
pub fn split_command(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut has = false;
    let mut quote: Option<char> = None;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some('\''), c) => cur.push(c),
            (_, '\\') => {
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
                has = true;
            }
            (None, '\'' | '"') => {
                quote = Some(c);
                has = true;
            }
            (None, c) if c.is_whitespace() => {
                if has || !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
                has = false;
            }
            (_, c) => cur.push(c),
        }
    }
    if has || !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Extensions run in the temp directory, so words of the command that name
/// an existing file relative to WebProbe's working directory (a script
/// path, `./run`) are made absolute first; everything else is left alone.
pub fn absolutize(words: Vec<String>) -> Vec<String> {
    words
        .into_iter()
        .map(|w| {
            let p = std::path::Path::new(&w);
            if !w.is_empty()
                && p.is_relative()
                && (w.contains('/') || w.contains('\\') || p.extension().is_some())
                && p.exists()
            {
                std::fs::canonicalize(p)
                    .map(|a| a.to_string_lossy().into_owned())
                    .unwrap_or(w)
            } else {
                w
            }
        })
        .collect()
}

/// Start one extension (blocking: JVM start-up or the process's register).
/// A Java extension is linked to `shared` for `Http.sendRequest` and events,
/// gets the project's saved data, and (`startup`: loaded with WebProbe)
/// opens its window only on demand.
pub fn start(
    item: &Installed,
    shared: &Arc<Shared>,
    startup: bool,
) -> Result<LoadedExtension, StartError> {
    let mut loaded = match item.kind {
        Kind::Java => {
            let data = crate::ext_host::with_host(shared, |h| {
                h.saved_data.get(item.source.trim()).cloned()
            });
            let opts = crate::ext_host::SidecarOptions {
                startup,
                data,
                ..crate::ext_host::SidecarOptions::for_this_session()
            };
            LoadedExtension::new(
                crate::ext_host::JavaSidecar::spawn_opts(
                    item.source.trim(),
                    Some(crate::ext_calls::host_link(shared)),
                    opts,
                )
                .map_err(StartError::Java)?,
            )
        }
        Kind::Process => {
            let words = absolutize(split_command(&item.source));
            let (program, args) = words.split_first().ok_or(StartError::EmptyCommand)?;
            LoadedExtension::new(crate::ext_process::ProcessExtension::spawn(
                program,
                args,
                HOOK_TIMEOUT,
            )?)
        }
    };
    loaded.enabled = item.enabled;
    loaded.source = Some(item.clone());
    Ok(loaded)
}

/// Load an extension in the background and append it to the host; the
/// outcome goes to the event log, and `done` is called with it.
pub fn start_in_background(
    shared: &Arc<Shared>,
    item: Installed,
    done: impl FnOnce(Result<String, String>) + Send + 'static,
) {
    let shared = Arc::clone(shared);
    crate::util::spawn_contained("ext_store", move || {
        let source = item.source.clone();
        let result = start(&item, &shared, false).map(|ext| {
            crate::ext_host::with_host(&shared, move |host| {
                let name = ext.hooks.extension_name().to_string();
                host.not_loaded.retain(|i| i.source != source);
                host.extensions.push(ext);
                name
            })
        });
        match &result {
            Ok(name) => shared.log(&format!(
                "Extension loaded: {name} ({} {})",
                item.kind.label(),
                item.source
            )),
            Err(e) => shared.log(&format!(
                "Extension failed to load ({} {}): {e}",
                item.kind.label(),
                item.source
            )),
        }
        shared.wake();
        done(result.map_err(|e| e.to_string()));
    });
}

/// The host's extensions that came from the store, in host order, with
/// their current enabled state (what `save` should write).
pub fn current(shared: &Shared) -> Vec<Installed> {
    crate::ext_host::with_host(shared, |host| {
        host.extensions
            .iter()
            .filter_map(|e| {
                e.source.clone().map(|s| Installed {
                    enabled: e.enabled,
                    ..s
                })
            })
            // Entries that failed to load stay remembered: saving after any other
            // change used to drop them from extensions.json.
            .chain(host.not_loaded.iter().cloned())
            .collect()
    })
}

/// Load every remembered extension, one after another, in order.
pub fn load_all(shared: &Arc<Shared>) {
    let list = load();
    if list.is_empty() {
        return;
    }
    let shared = Arc::clone(shared);
    crate::util::spawn_contained("ext_store", move || {
        for item in list {
            match start(&item, &shared, true) {
                Ok(ext) => {
                    shared.log(&format!(
                        "Extension loaded: {} ({} {})",
                        ext.hooks.extension_name(),
                        item.kind.label(),
                        item.source
                    ));
                    crate::ext_host::with_host(&shared, |h| h.extensions.push(ext));
                }
                // Kept in the list: a failed load is reported, not forgotten.
                Err(e) => {
                    shared.log(&format!(
                        "Extension failed to load ({} {}): {e}",
                        item.kind.label(),
                        item.source
                    ));
                    crate::ext_host::with_host(&shared, |h| h.not_loaded.push(item.clone()));
                }
            }
            shared.wake();
        }
    });
}

/// What a batch run (`webprobe-headless`) asked to load before it starts
/// (#964): extension jars named on the command line, the installed list, and
/// Burp's `--disable-extensions`, which wins over both.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeadlessExtensions {
    pub jars: Vec<String>,
    pub installed: bool,
    pub disabled: bool,
}

impl HeadlessExtensions {
    /// Whether any extension is to be loaded at all.
    pub fn is_requested(&self) -> bool {
        !self.disabled && (!self.jars.is_empty() || self.installed)
    }

    /// The extensions to load, in order: the jars given, then the installed
    /// list (with its saved enabled flags) when asked for.
    fn items(&self, installed: Vec<Installed>) -> Vec<Installed> {
        if !self.is_requested() {
            return Vec::new();
        }
        let mut items: Vec<Installed> = self
            .jars
            .iter()
            .map(|jar| Installed {
                kind: Kind::Java,
                source: jar.clone(),
                enabled: true,
            })
            .collect();
        if self.installed {
            items.extend(installed);
        }
        items
    }

    /// The note printed before the run starts: extension code can send
    /// requests of its own, so loading one is a visible choice. `None` when
    /// nothing is requested.
    pub fn egress_note(&self, installed: Vec<Installed>) -> Option<String> {
        let items = self.items(installed);
        if items.is_empty() {
            return None;
        }
        let mut note = String::from(
            "Loading extensions for this run. Extension code can send requests of its own; \
             they go through the same scope and upstream proxy rules as the run.\n",
        );
        for item in &items {
            note.push_str(&format!("  {} {}\n", item.kind.label(), item.source));
        }
        Some(note)
    }
}

/// Load what a batch run asked for and wait for it: each extension is loaded
/// in turn, all within `timeout`. `Ok` lists the names that loaded; `Err`
/// lists every extension that did not (a missing file, a load error, a
/// timeout), so the caller can stop before any traffic is sent.
pub fn load_headless(
    shared: &Arc<Shared>,
    request: &HeadlessExtensions,
    timeout: Duration,
) -> Result<Vec<String>, Vec<String>> {
    let items = request.items(if request.installed {
        load()
    } else {
        Vec::new()
    });
    let deadline = std::time::Instant::now() + timeout;
    let mut names = Vec::new();
    let mut failures = Vec::new();
    for item in items {
        let what = format!("{} {}", item.kind.label(), item.source);
        if item.kind == Kind::Java && !std::path::Path::new(item.source.trim()).is_file() {
            failures.push(format!("{what}: not a file"));
            continue;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let (sh, it) = (Arc::clone(shared), item.clone());
        crate::util::spawn_contained("ext_load", move || {
            let _ = tx.send(start(&it, &sh, true).map_err(|e| e.to_string()));
        });
        match rx.recv_timeout(deadline.saturating_duration_since(std::time::Instant::now())) {
            Ok(Ok(ext)) => {
                names.push(ext.hooks.extension_name().to_string());
                crate::ext_host::with_host(shared, |h| h.extensions.push(ext));
            }
            Ok(Err(e)) => failures.push(format!("{what}: {e}")),
            Err(_) => failures.push(format!(
                "{what}: did not load within {} s",
                timeout.as_secs()
            )),
        }
    }
    if failures.is_empty() {
        Ok(names)
    } else {
        Err(failures)
    }
}

/// All extension startup paths share this gate, including development hooks:
/// the desktop app and `webprobe-headless` both load their extensions here
/// (#964). The injected environment reader keeps the disabled-path test free
/// of global environment mutation and proves that no startup source is
/// inspected.
pub fn load_startup_extensions(
    shared: &Arc<Shared>,
    disable_extensions: bool,
    env: impl Fn(&str) -> Option<String>,
) {
    if disable_extensions {
        return;
    }
    // Test hook: register the built-in example extension, e.g. WEBPROBE_EXT_TEST=1
    if env("WEBPROBE_EXT_TEST").is_some() {
        crate::ext_host::with_host(shared, |h| {
            h.extensions.push(LoadedExtension::new(
                crate::ext_host::ExampleHeaderExtension,
            ));
        });
        shared.log("Registered example extension: Example header add (ProxyRequestHandler)");
    }
    // Path B: load a real Montoya .jar extension through the sidecar JVM,
    // e.g. WEBPROBE_EXT_JAR=app/sidecar/demo-ext/demo-ext.jar
    if let Some(ext_jar) = env("WEBPROBE_EXT_JAR") {
        let opts = crate::ext_host::SidecarOptions {
            startup: true,
            ..crate::ext_host::SidecarOptions::for_this_session()
        };
        match crate::ext_host::JavaSidecar::spawn_opts(
            &ext_jar,
            Some(crate::ext_calls::host_link(shared)),
            opts,
        ) {
            Ok(sidecar) => {
                shared.log(&format!(
                    "Sidecar JVM loaded Montoya extension: {} ({})",
                    sidecar.extension_name(),
                    sidecar.hooks_registered()
                ));
                crate::ext_host::with_host(shared, |h| {
                    h.extensions.push(LoadedExtension::new(sidecar));
                });
            }
            Err(e) => shared.log(&format!("Sidecar JVM failed to load {ext_jar}: {e}")),
        }
    }
    // Extensions the user installed earlier (Extensions > Installed), loaded
    // in the background. Burp's --disable-extensions skips them, and so does
    // WEBPROBE_NO_EXTENSIONS=1 (QA runs).
    if env("WEBPROBE_NO_EXTENSIONS").is_none() {
        load_all(shared);
        // S-03: the enabled active Bambda scan checks run as extensions.
        crate::bambda_active::load_enabled_in_background(shared);
    }
}

/// One catalogue entry (the BApp Store's role for WebProbe extensions):
/// `extensions/catalogue.json` next to the binary or in the source tree.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct CatalogueEntry {
    pub name: String,
    pub description: String,
    pub kind: Kind,
    /// Command line (process) or jar path (java); `{dir}` is the catalogue's
    /// directory.
    pub command: String,
    /// Programs the extension needs on PATH (its dependency view).
    #[serde(default)]
    pub requires: Vec<String>,
}

impl CatalogueEntry {
    /// What to install: the command with `{dir}` filled in.
    pub fn installed(&self, dir: &std::path::Path) -> Installed {
        let d = dir.to_string_lossy();
        // A process command is split like a shell line, so the directory is
        // quoted (installations live under paths with spaces); a jar path
        // is used as it is.
        let filled = match self.kind {
            Kind::Process => self
                .command
                .replace("{dir}", &format!("'{}'", d.replace('\'', "'\\''"))),
            Kind::Java => self.command.replace("{dir}", &d),
        };
        Installed {
            kind: self.kind,
            source: filled,
            enabled: true,
        }
    }
}

/// Where the catalogue lives (`paths::extensions_dir`): an override, an
/// `extensions/` directory next to the binary, else the catalogue embedded
/// in the binary, written out to WebProbe's data directory.
pub fn catalogue_dir() -> Option<PathBuf> {
    crate::paths::extensions_dir()
        .ok()
        .map(|d| std::fs::canonicalize(&d).unwrap_or(d))
}

pub fn load_catalogue(dir: &std::path::Path) -> Result<Vec<CatalogueEntry>, String> {
    let text = crate::util::read_text_file_capped(
        &dir.join("catalogue.json"),
        crate::util::MAX_TEXT_FILE_BYTES,
    )
    .map_err(|e| e.to_string())?;
    serde_json::from_str(&text).map_err(|e| format!("catalogue.json: {e}"))
}

/// Whether `program` is runnable: an existing path, or found on PATH.
pub fn program_available(program: &str) -> bool {
    let p = std::path::Path::new(program);
    if p.components().count() > 1 {
        return p.is_file();
    }
    std::env::var_os("PATH")
        .is_some_and(|path| std::env::split_paths(&path).any(|d| d.join(program).is_file()))
}

/// The runtime an installed extension depends on: the process command's
/// program, or java for a Montoya jar.
pub fn runtime_of(item: &Installed) -> String {
    match item.kind {
        Kind::Java => "java".into(),
        Kind::Process => split_command(&item.source)
            .into_iter()
            .next()
            .unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn jar_request(jars: &[&str]) -> HeadlessExtensions {
        HeadlessExtensions {
            jars: jars.iter().map(|j| j.to_string()).collect(),
            ..Default::default()
        }
    }

    /// #964: a default run requests nothing, prints no note and loads nothing.
    #[test]
    fn a_default_headless_run_requests_no_extension() {
        let none = HeadlessExtensions::default();
        assert!(!none.is_requested());
        assert_eq!(none.egress_note(Vec::new()), None);
        let shared = Shared::in_memory();
        assert_eq!(
            load_headless(&shared, &none, Duration::from_secs(1)),
            Ok(Vec::new())
        );
    }

    /// `--disable-extensions` wins over both sources.
    #[test]
    fn disabling_extensions_beats_a_requested_jar_and_the_installed_list() {
        let mut request = jar_request(&["/x/a.jar"]);
        request.installed = true;
        request.disabled = true;
        assert!(!request.is_requested());
        let installed = vec![Installed {
            kind: Kind::Java,
            source: "/x/b.jar".into(),
            enabled: true,
        }];
        assert_eq!(request.egress_note(installed), None);
        let shared = Shared::in_memory();
        assert_eq!(
            load_headless(&shared, &request, Duration::from_secs(1)),
            Ok(Vec::new())
        );
    }

    /// The note names every extension that will load, installed ones too.
    #[test]
    fn the_egress_note_names_every_requested_extension() {
        let mut request = jar_request(&["/x/a.jar", "/x/b.jar"]);
        request.installed = true;
        let installed = vec![Installed {
            kind: Kind::Process,
            source: "python3 ext.py".into(),
            enabled: false,
        }];
        let note = request.egress_note(installed).expect("a note");
        for needle in [
            "/x/a.jar",
            "/x/b.jar",
            "python3 ext.py",
            "requests of its own",
        ] {
            assert!(note.contains(needle), "{needle}: {note}");
        }
    }

    /// A path that is not a file fails loudly and names itself; nothing loads.
    #[test]
    fn a_missing_or_broken_extension_is_reported_not_skipped() {
        let shared = Shared::in_memory();
        let dir = std::env::temp_dir().join(format!("wp-hl-ext-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let text = dir.join("not-a-jar.jar");
        std::fs::write(&text, "this is not a jar").unwrap();
        let request = jar_request(&["/no/such/ext.jar", text.to_str().unwrap()]);
        let failures = load_headless(&shared, &request, Duration::from_secs(30)).unwrap_err();
        assert_eq!(failures.len(), 2, "{failures:?}");
        assert!(
            failures[0].contains("/no/such/ext.jar: not a file"),
            "{failures:?}"
        );
        assert!(failures[1].contains("not-a-jar.jar"), "{failures:?}");
        crate::ext_host::with_host(&shared, |h| assert!(h.extensions.is_empty()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn disable_extensions_blocks_all_startup_sources() {
        let shared = Shared::in_memory();
        load_startup_extensions(&shared, true, |key| {
            panic!("disabled extensions must not inspect startup source {key}")
        });
        crate::ext_host::with_host(&shared, |host| assert!(host.extensions.is_empty()));
        assert!(!shared.events.lock().iter().any(|e| e.contains("extension")));
    }

    #[test]
    fn enabled_startup_can_load_example_hook() {
        let shared = Shared::in_memory();
        load_startup_extensions(&shared, false, |key| match key {
            "WEBPROBE_EXT_TEST" | "WEBPROBE_NO_EXTENSIONS" => Some("1".into()),
            _ => None,
        });
        crate::ext_host::with_host(&shared, |host| assert_eq!(host.extensions.len(), 1));
    }

    #[test]
    fn command_lines_split_like_a_shell() {
        assert_eq!(
            split_command("python3 -I ext.py"),
            ["python3", "-I", "ext.py"]
        );
        assert_eq!(
            split_command(r#"  "/opt/My Ext/run" --name 'a b' x\ y "" "#),
            ["/opt/My Ext/run", "--name", "a b", "x y", ""]
        );
        assert!(split_command("   ").is_empty());
    }

    #[test]
    fn relative_script_paths_are_made_absolute() {
        // `absolutize` only rewrites relative paths that exist relative to
        // the process CWD, and tests run from different directories
        // depending on the harness (crate dir vs workspace root). Build
        // the relative word from the manifest dir so the example exists
        // relative to wherever CWD is.
        let target = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../extensions/examples/marker_reflection.py");
        let cwd = std::path::Path::new(".").canonicalize().unwrap();
        let target = target.canonicalize().unwrap();
        let cwd_parts: Vec<_> = cwd.components().collect();
        let tgt_parts: Vec<_> = target.components().collect();
        let common = cwd_parts
            .iter()
            .zip(&tgt_parts)
            .take_while(|(a, b)| a == b)
            .count();
        let mut rel = std::path::PathBuf::new();
        for _ in common..cwd_parts.len() {
            rel.push("..");
        }
        for part in &tgt_parts[common..] {
            rel.push(part.as_os_str());
        }
        let w = absolutize(vec![
            "python3".to_string(),
            "-I".to_string(),
            rel.to_string_lossy().into_owned(),
            "--x".to_string(),
            "1".to_string(),
        ]);
        assert_eq!(
            &w[..2],
            ["python3", "-I"],
            "a program name on PATH is left alone"
        );
        assert!(
            std::path::Path::new(&w[2]).is_absolute() && w[2].ends_with("marker_reflection.py"),
            "{w:?}"
        );
        assert_eq!(&w[3..], ["--x", "1"]);
    }

    #[test]
    fn catalogue_loads_and_fills_its_directory() {
        let dir = catalogue_dir().expect("source-tree catalogue");
        let cat = load_catalogue(&dir).unwrap();
        assert!(cat.len() >= 3);
        let item = cat
            .iter()
            .find(|c| c.name.starts_with("Security headers"))
            .unwrap()
            .installed(&dir);
        assert_eq!(item.kind, Kind::Process);
        assert!(
            !item.source.contains("{dir}") && item.source.ends_with("examples/security_headers.py"),
            "{}",
            item.source
        );
        // Directories with spaces (and quotes) survive the command split.
        let spaced = CatalogueEntry {
            name: "x".into(),
            description: String::new(),
            kind: Kind::Process,
            command: "python3 -I {dir}/a.py".into(),
            requires: vec![],
        };
        let words = split_command(
            &spaced
                .installed(std::path::Path::new("/opt/Craft Anything/it's"))
                .source,
        );
        assert_eq!(words, ["python3", "-I", "/opt/Craft Anything/it's/a.py"]);
        assert_eq!(runtime_of(&item), "python3");
        assert!(program_available("sh"));
        assert!(!program_available("definitely-not-a-program-xyz"));
    }

    #[test]
    fn list_round_trips_through_the_config_dir() {
        let dir = std::env::temp_dir().join(format!("wp-ext-store-{}", std::process::id()));
        let file = dir.join("extensions.json");
        let list = vec![
            Installed {
                kind: Kind::Process,
                source: "python3 -I a.py".into(),
                enabled: true,
            },
            Installed {
                kind: Kind::Java,
                source: "/x/b.jar".into(),
                enabled: false,
            },
        ];
        save_to(&file, &list).unwrap();
        assert_eq!(load_from(&file), list);
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(text.contains("\"kind\": \"process\""), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
