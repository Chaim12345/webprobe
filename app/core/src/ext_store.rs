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
use webprobe_support::ext::{ProxyHooks as _, RunState};

pub use webprobe_support::ext::{
    ExtSettings, ext_settings_file, load_ext_settings, save_ext_settings,
};
pub use webprobe_support::ext::{Installed, Kind, OutputRouting, OutputTo, Stream};

/// Per-call deadline for process extensions.
pub const HOOK_TIMEOUT: Duration = Duration::from_secs(2);

pub fn store_file() -> Option<PathBuf> {
    if let Some(d) = std::env::var_os("WEBPROBE_CONFIG_DIR") {
        return Some(PathBuf::from(d).join("extensions.json"));
    }
    crate::tls::default_ca_dir().map(|d| d.join("extensions.json"))
}

/// The saved extension list as read: the entries this build understands,
/// plus the raw JSON of entries it does not (a kind or fields a newer build
/// wrote), kept verbatim so saving the list never drops them (F-25). Same
/// idea as `ext_host`'s `not_loaded`, which keeps known entries that failed
/// to start: what this build cannot use, it still owes safe-keeping.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct InstalledList {
    /// Entries that parsed as an [`Installed`] this build knows.
    pub known: Vec<Installed>,
    /// Entries that did not parse, exactly as they stood in the file.
    pub unknown: Vec<serde_json::Value>,
    /// The file this list was read from exists but could not be read or
    /// parsed: the list then holds less than the file, so saving it would
    /// overwrite good data with nothing (F-25 review). A list carrying
    /// this is refused by [`save_to`].
    pub load_error: Option<String>,
    /// The startup load is still starting extensions in the background:
    /// the list holds only what has started so far, so [`save_to`]
    /// refuses it too.
    pub loading: bool,
}

impl InstalledList {
    /// A list that could not be read, carrying only the reason.
    fn failed(reason: String) -> Self {
        InstalledList {
            load_error: Some(reason),
            ..Default::default()
        }
    }
    /// Parse the file's text entry by entry: the top level must be a JSON
    /// array (anything else is a whole-file error), then each entry is an
    /// [`Installed`] this build knows or is kept aside verbatim.
    fn parse(text: &str) -> Result<Self, serde_json::Error> {
        let entries: Vec<serde_json::Value> = serde_json::from_str(text)?;
        let mut out = InstalledList::default();
        for entry in entries {
            match serde_json::from_value::<Installed>(entry.clone()) {
                Ok(known) => out.known.push(known),
                Err(_) => out.unknown.push(entry),
            }
        }
        Ok(out)
    }

    /// The entries as one JSON array: the known ones in their current
    /// state, then the unknown ones verbatim (appended like `not_loaded`
    /// entries are: the file's order is the load order, and an entry no
    /// build here loads has no order to keep).
    fn to_json(&self) -> Result<Vec<u8>, serde_json::Error> {
        let mut entries: Vec<serde_json::Value> = self
            .known
            .iter()
            .map(serde_json::to_value)
            .collect::<Result<_, _>>()?;
        entries.extend(self.unknown.iter().cloned());
        serde_json::to_vec_pretty(&entries)
    }
}

pub fn load() -> InstalledList {
    store_file().map(|f| load_from(&f)).unwrap_or_default()
}

/// The saved list, with the reason when it cannot be had: a list that exists
/// but cannot be read or parsed is an error here, not an empty list (a batch
/// run that asked for the installed extensions must not quietly start
/// without them). No file means nothing was ever installed. An entry this
/// build does not understand is an error too: the batch must not quietly
/// start with a subset of what the operator installed.
pub fn try_load() -> Result<InstalledList, StoreError> {
    try_load_from(&store_file().ok_or(StoreError::NoConfigDir)?)
}

/// [`try_load`] for a given file.
pub fn try_load_from(file: &std::path::Path) -> Result<InstalledList, StoreError> {
    if !file.exists() {
        return Ok(InstalledList::default());
    }
    let text = crate::util::read_text_file_capped(file, crate::util::MAX_TEXT_FILE_BYTES)
        .map_err(|e| StoreError::Read(format!("{}: {e}", file.display())))?;
    let list = InstalledList::parse(&text)
        .map_err(|e| StoreError::Parse(format!("{}: {e}", file.display())))?;
    if !list.unknown.is_empty() {
        return Err(StoreError::Parse(format!(
            "{}: {} extension entr{} this build does not understand (written by a newer WebProbe?)",
            file.display(),
            list.unknown.len(),
            if list.unknown.len() == 1 { "y" } else { "ies" },
        )));
    }
    Ok(list)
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
    /// The saved list exists but could not be read.
    #[error("{0}")]
    Read(String),
    /// The saved list is not a valid list of extensions.
    #[error("{0}")]
    Parse(String),
    /// The file the list came from could not be read; saving would
    /// overwrite it with less than it holds (F-25 review).
    #[error(
        "not saving extensions.json: it could not be read ({0}); fix or remove it and restart WebProbe"
    )]
    LoadFailed(String),
    /// The startup load is still starting extensions; a save now would
    /// drop the entries not yet started (F-25 review).
    #[error("not saving extensions.json: extensions are still loading; try again in a moment")]
    LoadInProgress,
}

/// Why an extension did not start.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum StartError {
    /// The Java sidecar did not load the extension.
    #[error("{0}")]
    Java(crate::ext_host::SidecarError),
    /// The installed bundle is not what PortSwigger signed.
    #[error("{0}")]
    Bapp(crate::bapp_bundle::StoreError),
    /// The process extension did not start or register.
    #[error(transparent)]
    Process(#[from] crate::ext_process::ProcessError),
    #[error("empty command")]
    EmptyCommand,
    /// The Wasm extension's manifest or module did not verify (F-25).
    /// Carried as text like the other store errors: WasmExtError holds an
    /// io::Error, which is neither Clone nor Eq.
    #[error("{0}")]
    Wasm(String),
    /// The Wasm extension verified, but the wasmtime runtime is not in
    /// this build (the `wasm-ext` feature is off).
    #[error("The Wasm extension verified, but this build has no Wasm runtime to start it (F-25)")]
    WasmUnavailable,
}

/// Callers that still carry errors as text keep working with `?`.
impl From<StartError> for String {
    fn from(e: StartError) -> String {
        e.to_string()
    }
}

pub fn save(list: &InstalledList) -> Result<(), StoreError> {
    save_to(&store_file().ok_or(StoreError::NoConfigDir)?, list)
}

pub fn load_from(f: &std::path::Path) -> InstalledList {
    // A missing file means nothing was ever installed; a file that exists
    // but cannot be read or parsed is a failed load, marked so no save
    // overwrites it (F-25 review).
    if !f.exists() {
        return InstalledList::default();
    }
    match crate::util::read_text_file_capped(f, crate::util::MAX_TEXT_FILE_BYTES) {
        Ok(text) => match InstalledList::parse(&text) {
            Ok(list) => list,
            Err(e) => InstalledList::failed(format!("{}: {e}", f.display())),
        },
        Err(e) => InstalledList::failed(format!("{}: {e}", f.display())),
    }
}

/// [`save`] for a given file. A list that stands for less than the file
/// on disk (the file could not be read, or the startup load is still
/// running) is refused: saving it would overwrite extensions.json with
/// less than it holds.
pub fn save_to(f: &std::path::Path, list: &InstalledList) -> Result<(), StoreError> {
    if let Some(reason) = &list.load_error {
        return Err(StoreError::LoadFailed(reason.clone()));
    }
    if list.loading {
        return Err(StoreError::LoadInProgress);
    }
    if let Some(d) = f.parent() {
        std::fs::create_dir_all(d).map_err(|e| StoreError::Io(e.to_string()))?;
    }
    let json = list
        .to_json()
        .map_err(|e| StoreError::Encode(e.to_string()))?;
    crate::files::write_atomic(f, &json)
        .map_err(|e| StoreError::Io(format!("{}: {e}", f.display())))
}

/// Split a command line into words: whitespace separates, single or double
/// quotes group, a backslash escapes the next character outside single quotes.
/// On Windows it separates the parts of a path, and escapes only a quote.
pub fn split_command(line: &str) -> Vec<String> {
    split_words(line, !cfg!(windows))
}

fn split_words(line: &str, backslash_escapes: bool) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut has = false;
    let mut quote: Option<char> = None;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some('\''), c) => cur.push(c),
            (_, '\\') if backslash_escapes || matches!(chars.peek(), Some('\'' | '"')) => {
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
    start_with(item, shared, startup, false)
}

/// [`start`], with `headless` forcing the JVM to run without a window even
/// when a display is set (a batch run).
pub fn start_with(
    item: &Installed,
    shared: &Arc<Shared>,
    startup: bool,
    headless: bool,
) -> Result<LoadedExtension, StartError> {
    let mut loaded = match item.kind {
        Kind::Java => {
            let file = crate::bapp_bundle::check_before_start(item.source.trim())
                .map_err(StartError::Bapp)?;
            let data = crate::ext_host::with_host(shared, |h| {
                h.saved_data.get(item.source.trim()).cloned()
            });
            let mut opts = crate::ext_host::SidecarOptions {
                startup,
                data,
                tap: routing_tap(shared, &item.routing),
                ..crate::ext_host::SidecarOptions::for_this_session()
            };
            opts.headless |= headless;
            LoadedExtension::new(
                crate::ext_host::JavaSidecar::spawn_opts(
                    &file,
                    Some(crate::ext_calls::host_link(shared)),
                    opts,
                )
                .map_err(StartError::Java)?,
            )
        }
        Kind::Process => {
            let words = absolutize(split_command(&item.source));
            let (program, args) = words.split_first().ok_or(StartError::EmptyCommand)?;
            LoadedExtension::new(crate::ext_process::ProcessExtension::spawn_tapped(
                program,
                args,
                HOOK_TIMEOUT,
                routing_tap(shared, &item.routing),
            )?)
        }
        Kind::Wasm => {
            // F-25: with the default `wasm-ext` feature the manifest
            // parses and the module's SHA-256 verifies here, so a
            // malformed or tampered extension reports its real error;
            // a verified module starts in the wasmtime host (slice c).
            // A build without the feature fails closed the same way.
            #[cfg(feature = "wasm-ext")]
            {
                let verified =
                    webprobe_wasmext::load_verified(std::path::Path::new(item.source.trim()))
                        .map_err(|e| StartError::Wasm(e.to_string()))?;
                LoadedExtension::new(
                    crate::ext_wasm::WasmExtension::load(&verified)
                        .map_err(|e| StartError::Wasm(e.to_string()))?,
                )
            }
            #[cfg(not(feature = "wasm-ext"))]
            return Err(StartError::WasmUnavailable);
        }
    };
    loaded.enabled = item.enabled;
    loaded.source = Some(item.clone());
    // #1002 review: an auto-reload starts it the same way again.
    loaded.launch = crate::ext_host::Launch { startup, headless };
    Ok(loaded)
}

/// App exit (#881): every loaded extension unloads while WebProbe is still
/// running, so its unloading handlers run, as when Burp exits. Reshaper,
/// for one, saves its rules only from its unloading handler; before this,
/// the sidecars were never dropped at exit and the handlers ran, if at all,
/// in an orphaned JVM after the window was gone. Each extension unloads on
/// its own thread (a sidecar waits up to 5 s for its JVM), all joined here.
pub fn unload_all(shared: &Shared) {
    let all: Vec<_> = crate::ext_host::with_host(shared, |h| {
        h.extensions.iter().map(|e| e.hooks.clone()).collect()
    });
    std::thread::scope(|s| {
        for hooks in &all {
            s.spawn(move || hooks.unload());
        }
    });
}

/// #1002: the tap that copies an extension's lines where its routing
/// says: appended to a file, or to WebProbe's standard error ("system
/// console"). None when both streams stay in the UI. A file that cannot be
/// written is reported once in the event log.
pub fn routing_tap(
    shared: &Arc<Shared>,
    routing: &webprobe_support::ext::OutputRouting,
) -> Option<webprobe_support::ext::LineTap> {
    use std::io::Write as _;
    use webprobe_support::ext::{OutputTo, Stream};
    if routing.is_ui() {
        return None;
    }
    let routing = routing.clone();
    // Weak: the tap lives in the extension, which the host in Shared owns.
    let shared = Arc::downgrade(shared);
    let files: std::sync::Mutex<std::collections::HashMap<String, std::fs::File>> =
        Default::default();
    let reported = std::sync::atomic::AtomicBool::new(false);
    Some(webprobe_support::ext::LineTap(Arc::new(
        move |stream, line| {
            let (to, file) = match stream {
                Stream::Output => (routing.output, routing.output_file.trim()),
                Stream::Errors => (routing.errors, routing.errors_file.trim()),
            };
            match to {
                OutputTo::Ui => {}
                // The user chose the console for this stream.
                OutputTo::Console => {
                    let _ = writeln!(std::io::stderr(), "{line}");
                }
                OutputTo::File => {
                    let Ok(mut open) = files.lock() else { return };
                    let written = match open.entry(file.to_string()) {
                        std::collections::hash_map::Entry::Occupied(e) => Ok(e.into_mut()),
                        std::collections::hash_map::Entry::Vacant(v) => std::fs::OpenOptions::new()
                            .create(true)
                            .append(true)
                            .open(file)
                            .map(|f| v.insert(f)),
                    }
                    .and_then(|f| writeln!(f, "{line}"));
                    if let Err(e) = written
                        && !reported.swap(true, std::sync::atomic::Ordering::SeqCst)
                        && let Some(shared) = shared.upgrade()
                    {
                        shared.log(&format!(
                            "Extension output could not be saved to {file}: {e}"
                        ));
                    }
                }
            }
        },
    )))
}

/// One watched file as the auto-reload watcher saw it: modification time,
/// size and a hash of its content; None while the file is missing.
pub type FileSig = Option<(std::time::SystemTime, u64, u64)>;

/// Ticks (seconds) before a failed reload is tried again while the files
/// stay as they are; doubled after each failure up to [`RETRY_MAX`].
const RETRY_FIRST: u32 = 5;
const RETRY_MAX: u32 = 60;

/// #1002: what the auto-reload watcher knows of one loaded extension: the
/// files it watches, their last signature, whether a change is waiting to
/// settle, and when a failed reload is tried again.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FileWatch {
    files: Vec<PathBuf>,
    sig: Option<Vec<FileSig>>,
    changed: bool,
    retry_in: u32,
    backoff: u32,
}

impl FileWatch {
    /// A watch over `files`, kept for the watch's life: a file deleted
    /// later is seen as missing, not dropped from the list.
    pub fn new(files: Vec<PathBuf>) -> Self {
        Self {
            files,
            ..Self::default()
        }
    }

    pub fn files(&self) -> &[PathBuf] {
        &self.files
    }

    /// Take this tick's signature; true when the files changed (or went
    /// missing) and have now stayed the same for a tick (a jar still being
    /// written is not loaded half-done), or when a failed reload is due
    /// again. The first signature only starts the watch.
    pub fn step(&mut self, sig: Vec<FileSig>) -> bool {
        let Some(before) = &self.sig else {
            self.sig = Some(sig);
            return false;
        };
        if *before != sig {
            self.sig = Some(sig);
            self.changed = true;
            self.retry_in = 0;
            self.backoff = 0;
            return false;
        }
        if std::mem::take(&mut self.changed) {
            return true;
        }
        if self.retry_in > 0 {
            self.retry_in -= 1;
            return self.retry_in == 0;
        }
        false
    }

    /// The reload this watch asked for failed: try again later while the
    /// files stay as they are, waiting longer each time. True for the first
    /// failure since the files changed (the one worth logging).
    pub fn failed(&mut self) -> bool {
        let first = self.backoff == 0;
        self.backoff = if first {
            RETRY_FIRST
        } else {
            (self.backoff * 2).min(RETRY_MAX)
        };
        self.retry_in = self.backoff;
        first
    }
}

/// The files an installed extension is loaded from: the jar, each word
/// of a process command that names a file (its script), or the Wasm
/// extension's manifest and module.
pub fn watched_files(item: &Installed) -> Vec<PathBuf> {
    match item.kind {
        Kind::Java => vec![PathBuf::from(item.source.trim())],
        Kind::Process => absolutize(split_command(&item.source))
            .into_iter()
            .map(PathBuf::from)
            .filter(|p| p.is_file())
            .collect(),
        Kind::Wasm => {
            let manifest = PathBuf::from(item.source.trim());
            #[cfg(feature = "wasm-ext")]
            {
                let mut files = vec![manifest.clone()];
                if let Ok(module) = webprobe_wasmext::module_path_for(&manifest) {
                    files.push(module);
                }
                files
            }
            #[cfg(not(feature = "wasm-ext"))]
            {
                vec![manifest]
            }
        }
    }
}

/// Each file's [`FileSig`], in order.
pub fn signature(files: &[PathBuf]) -> Vec<FileSig> {
    signature_since(files, &[])
}

/// A file written less than this ago is read again even when its time and size
/// are the same: a second write may fall within what the time tells apart.
const TIME_SETTLED: std::time::Duration = std::time::Duration::from_secs(5);

/// [`signature`], one tick after `before`: the watcher asks every second, so a
/// file whose time and size are the same is not read again.
fn signature_since(files: &[PathBuf], before: &[FileSig]) -> Vec<FileSig> {
    use std::hash::{Hash as _, Hasher as _};
    files
        .iter()
        .enumerate()
        .map(|(i, f)| {
            let m = std::fs::metadata(f).ok()?;
            let t = m.modified().ok()?;
            if let Some(Some(old)) = before.get(i)
                && (old.0, old.1) == (t, m.len())
                && t.elapsed().is_ok_and(|ago| ago > TIME_SETTLED)
            {
                return Some(*old);
            }
            let mut h = std::collections::hash_map::DefaultHasher::new();
            std::fs::read(f).ok()?.hash(&mut h);
            Some((t, m.len(), h.finish()))
        })
        .collect()
}

/// The key a loaded extension's watch is kept under: its hooks' address,
/// so each loaded instance (the same source can be loaded twice) has its
/// own watch and is the one replaced.
fn instance_key(hooks: &Arc<dyn webprobe_support::ext::ProxyHooks>) -> usize {
    Arc::as_ptr(hooks).cast::<()>() as usize
}

/// One auto-reload tick: each loaded extension with "Reload extension
/// automatically when file changes" whose files changed and settled is
/// started again, the way it was first started (at startup, headless), and
/// takes that instance's place (the old one is unloaded). A reload that
/// fails keeps the running one, says why in the event log once, and is
/// tried again while the files stay as they are. Returns how many were
/// reloaded.
pub fn reload_changed(
    shared: &Arc<Shared>,
    watches: &mut std::collections::HashMap<usize, FileWatch>,
) -> usize {
    type Watched = (
        Arc<dyn webprobe_support::ext::ProxyHooks>,
        Installed,
        crate::ext_host::Launch,
    );
    let watched: Vec<Watched> = crate::ext_host::with_host(shared, |h| {
        h.extensions
            .iter()
            .filter(|e| e.hooks.run_state() == RunState::Running)
            .filter_map(|e| {
                let s = e.source.clone().filter(|s| s.auto_reload)?;
                Some((Arc::clone(&e.hooks), s, e.launch))
            })
            .collect()
    });
    watches.retain(|k, _| watched.iter().any(|(h, ..)| instance_key(h) == *k));
    let mut reloaded = 0;
    for (hooks, item, launch) in watched {
        let watch = watches
            .entry(instance_key(&hooks))
            .or_insert_with(|| FileWatch::new(watched_files(&item)));
        let now = signature_since(watch.files(), watch.sig.as_deref().unwrap_or_default());
        if !watch.step(now) {
            continue;
        }
        match start_with(&item, shared, launch.startup, launch.headless) {
            Ok(fresh) => {
                let name = fresh.hooks.extension_name().to_string();
                if put_in_place(shared, &hooks, fresh) {
                    shared.log(&format!(
                        "Extension reloaded after its file changed: {name} ({} {})",
                        item.kind.label(),
                        item.source
                    ));
                    reloaded += 1;
                }
            }
            Err(e) => {
                if watch.failed() {
                    shared.log(&format!(
                        "Extension reload failed, the loaded one keeps running and it is \
                         tried again while the file stays as it is ({} {}): {e}",
                        item.kind.label(),
                        item.source
                    ));
                }
            }
        }
        shared.wake();
    }
    reloaded
}

/// How long the first use of Java may take: a JDK of 200 MB may be downloaded
/// first, and WebProbe's bridge is compiled.
const PREPARE_LIMIT: Duration = Duration::from_secs(600);

/// Get ready what every Java extension needs, within [`PREPARE_LIMIT`].
fn prepare_java() -> Result<(), StartError> {
    use crate::ext_host::SidecarError;
    let (tx, rx) = std::sync::mpsc::channel();
    crate::util::spawn_contained("ext_prepare", move || {
        let _ = tx.send(crate::ext_host::prepare_java());
    });
    let done = rx.recv_timeout(PREPARE_LIMIT).unwrap_or_else(|e| {
        Err(SidecarError::Resource(match e {
            std::sync::mpsc::RecvTimeoutError::Timeout => format!(
                "Java was not ready for extensions within {} s",
                PREPARE_LIMIT.as_secs()
            ),
            std::sync::mpsc::RecvTimeoutError::Disconnected => {
                "getting Java ready for extensions stopped without a result".into()
            }
        }))
    });
    done.map_err(StartError::Java)
}

/// Put `fresh` in the place of the extension with `hooks`, which is unloaded.
/// False when that one was removed meanwhile: then `fresh` is not wanted.
fn put_in_place(
    shared: &Shared,
    hooks: &Arc<dyn webprobe_support::ext::ProxyHooks>,
    mut fresh: LoadedExtension,
) -> bool {
    let swapped = crate::ext_host::with_host(shared, |h| {
        let mut all = h.extensions.iter_mut();
        match all.find(|e| Arc::ptr_eq(&e.hooks, hooks)) {
            Some(old) => {
                fresh.enabled = old.enabled;
                Ok(std::mem::replace(old, fresh))
            }
            None => Err(fresh),
        }
    });
    // Dropped, and so unloaded, outside the host lock: that can take time.
    swapped.is_ok()
}

/// Start an extension that has stopped once more, in its place in the list
/// and with the data it had. Its name, or None when it is not in the list any
/// more or was not installed from anywhere.
pub fn restart(
    shared: &Arc<Shared>,
    hooks: &Arc<dyn webprobe_support::ext::ProxyHooks>,
) -> Result<Option<String>, StartError> {
    let found = crate::ext_host::with_host(shared, |h| {
        let mut all = h.extensions.iter();
        let e = all.find(|e| Arc::ptr_eq(&e.hooks, hooks))?;
        let (item, launch) = (e.source.clone()?, e.launch);
        let key = crate::ext_host::extension_key(e);
        if let Some(data) = hooks.extension_data() {
            h.saved_data.insert(key, data);
        }
        Some((item, launch))
    });
    let Some((item, launch)) = found else {
        return Ok(None);
    };
    let fresh = start_with(&item, shared, launch.startup, launch.headless)?;
    let name = fresh.hooks.extension_name().to_string();
    Ok(put_in_place(shared, hooks, fresh).then_some(name))
}

/// [`restart`] on a thread of its own; the outcome goes to the event log.
/// `done` is called at the end.
pub fn restart_in_background(
    shared: &Arc<Shared>,
    hooks: Arc<dyn webprobe_support::ext::ProxyHooks>,
    done: impl FnOnce() + Send + 'static,
) {
    let shared = Arc::clone(shared);
    crate::util::spawn_contained("ext_restart", move || {
        if let Some(text) = restart_and_say(&shared, &hooks) {
            shared.log(&text);
        }
        done();
        shared.wake();
    });
}

/// [`restart`], and what there is to say about it.
fn restart_and_say(
    shared: &Arc<Shared>,
    hooks: &Arc<dyn webprobe_support::ext::ProxyHooks>,
) -> Option<String> {
    match restart(shared, hooks) {
        Ok(name) => name.map(|name| format!("Extension {name} was started again")),
        Err(e) => Some(format!(
            "Extension {} could not be started again: {e}",
            hooks.extension_name()
        )),
    }
}

/// In a run without a window nobody can press Restart: start an extension
/// that stops again by itself, once in the run for each.
fn restart_when_stopped(shared: &Arc<Shared>) {
    /// Where the extensions came from that had their restart.
    #[derive(Default, Clone)]
    struct Restarted(Arc<webprobe_support::sync::Mutex<std::collections::BTreeSet<String>>>);
    let weak = Arc::downgrade(shared);
    let restart_stopped = move || {
        let Some(shared) = weak.upgrade() else { return };
        // A start takes seconds, and the caller is the extension's reader.
        crate::util::spawn_contained("ext_restart", move || {
            let had: Restarted = shared.tool_state.get_or_insert();
            for (hooks, source) in stopped(&shared) {
                let first = had.0.lock().insert(source);
                if first && let Some(text) = restart_and_say(&shared, &hooks) {
                    crate::ext_calls::report_extension(&shared, &text);
                }
            }
        });
    };
    crate::ext_calls::when_extension_stops(shared, Arc::new(restart_stopped));
}

type Stopped = (Arc<dyn webprobe_support::ext::ProxyHooks>, String);

/// The extensions loaded for a run without a window that have stopped though
/// nobody wanted them to, and where they came from.
fn stopped(shared: &Shared) -> Vec<Stopped> {
    crate::ext_host::with_host(shared, |h| {
        let all = h.extensions.iter().filter(|e| e.launch.headless);
        all.filter(|e| !e.hooks.healthy() && !e.hooks.ended_as_asked())
            .filter_map(|e| Some((Arc::clone(&e.hooks), e.source.as_ref()?.source.clone())))
            .collect()
    })
}

/// The names of the extensions a headless run was to have and is without: they
/// stopped, and the one restart did not bring them back or has yet to.
pub fn missing(shared: &Shared) -> Vec<String> {
    let stopped = stopped(shared).into_iter();
    stopped
        .map(|(hooks, _)| hooks.extension_name().to_string())
        .collect()
}

/// Start the auto-reload watcher once per session: a tick a second while
/// any extension asks for it. It ends with the session (the Shared it
/// holds weakly is gone).
pub fn watch_for_changes(shared: &Arc<Shared>) {
    #[derive(Default, Clone)]
    struct Watching(Arc<std::sync::atomic::AtomicBool>);
    let flag = shared.tool_state.get_or_insert::<Watching>();
    if flag.0.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    let weak = Arc::downgrade(shared);
    crate::util::spawn_contained("ext-auto-reload", move || {
        let (_keep, tick) = std::sync::mpsc::channel::<()>();
        let mut watches = std::collections::HashMap::new();
        while let Err(std::sync::mpsc::RecvTimeoutError::Timeout) =
            tick.recv_timeout(Duration::from_secs(1))
        {
            let Some(shared) = weak.upgrade() else { break };
            reload_changed(&shared, &mut watches);
        }
    });
}

/// Load an extension in the background and append it to the host; the
/// outcome goes to the event log, and `done` is called with it. One that is
/// switched off is listed, not started (#1796).
pub fn start_in_background(
    shared: &Arc<Shared>,
    item: Installed,
    done: impl FnOnce(Result<String, String>) + Send + 'static,
) {
    start_in_background_live(shared, item, move |r| {
        done(r.map(|(name, _)| name).map_err(|e| e.to_string()))
    });
}

/// [`start_in_background`], with the loaded instance's hooks (held weakly)
/// so a caller can keep reading that very instance's lines (#1002 review).
pub fn start_in_background_live(
    shared: &Arc<Shared>,
    item: Installed,
    done: impl FnOnce(Result<(String, LiveHooks), StartError>) + Send + 'static,
) {
    let shared = Arc::clone(shared);
    crate::util::spawn_contained("ext_store", move || {
        let source = item.source.clone();
        if item.auto_reload {
            watch_for_changes(&shared);
        }
        let ext = if item.enabled {
            start(&item, &shared, false)
        } else {
            Ok(listed_only(&item))
        };
        let result = ext.map(|ext| {
            crate::ext_host::with_host(&shared, move |host| {
                let name = ext.hooks.extension_name().to_string();
                let live = LiveHooks(Arc::downgrade(&ext.hooks));
                host.not_loaded.retain(|i| i.source != source);
                host.extensions.push(ext);
                (name, live)
            })
        });
        match &result {
            Ok((name, _)) => shared.log(&format!(
                "Extension {}: {name} ({} {})",
                if item.enabled {
                    "loaded"
                } else {
                    "added, switched off"
                },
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
        done(result);
    });
}

/// One loaded extension instance, held weakly: its kept lines as they
/// arrive, for as long as it stays loaded.
#[derive(Clone)]
pub struct LiveHooks(pub std::sync::Weak<dyn webprobe_support::ext::ProxyHooks>);

impl LiveHooks {
    /// The instance's kept lines now; empty once it is unloaded.
    pub fn lines(&self) -> Vec<String> {
        self.0.upgrade().map(|h| h.errors()).unwrap_or_default()
    }
}

impl std::fmt::Debug for LiveHooks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LiveHooks")
    }
}

impl PartialEq for LiveHooks {
    fn eq(&self, other: &Self) -> bool {
        std::sync::Weak::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for LiveHooks {}

/// The host's extensions that came from the store, in host order, with
/// their current enabled state (what `save` should write).
pub fn current(shared: &Shared) -> InstalledList {
    crate::ext_host::with_host(shared, |host| InstalledList {
        known: host
            .extensions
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
            .collect(),
        // Entries this build does not understand stay verbatim (F-25).
        unknown: host.unknown_entries.clone(),
        load_error: host.load_error.clone(),
        loading: host.startup_loading,
    })
}

/// Stands in `host.extensions` for an installed extension that is switched
/// off (#1796), so it keeps its place in the list (the hook order) and in
/// extensions.json while none of its code runs. It also stands there while
/// [`set_enabled`]'s worker stops the running one or starts it again.
struct StandIn {
    name: String,
    /// A worker is stopping or starting the extension; it does what the
    /// row's switch says once it is done, so a click meanwhile only flips
    /// the switch. Changed with the host locked.
    changing: std::sync::atomic::AtomicBool,
    /// The extension being stopped, so WebProbe's exit waits for its
    /// unloading handlers ([`unload_all`]).
    stopping: webprobe_support::sync::Mutex<Option<Hooks>>,
}

type Hooks = Arc<dyn webprobe_support::ext::ProxyHooks>;

impl webprobe_support::ext::ProxyHooks for StandIn {
    fn extension_name(&self) -> &str {
        &self.name
    }
    fn run_state(&self) -> RunState {
        if self.changing.load(std::sync::atomic::Ordering::SeqCst) {
            RunState::Changing
        } else {
            RunState::Off
        }
    }
    fn unload(&self) {
        let stopping = self.stopping.lock().clone();
        if let Some(hooks) = stopping {
            hooks.unload();
        }
    }
}

/// What an extension that was never started goes by: only the extension
/// itself knows its name, so it is its file or command.
fn listed_name(item: &Installed) -> String {
    let source = item.source.trim();
    let file = std::path::Path::new(source).file_name();
    match (item.kind, file) {
        (Kind::Java, Some(file)) => file.to_string_lossy().into_owned(),
        _ => source.to_string(),
    }
}

/// A switched-off extension as listed when it was never started.
fn listed_only(item: &Installed) -> LoadedExtension {
    let mut listed = LoadedExtension::new(StandIn {
        name: listed_name(item),
        changing: false.into(),
        stopping: Default::default(),
    });
    listed.enabled = false;
    listed.source = Some(item.clone());
    listed
}

/// The switch of the extension at `index` (#1796): off stops it, on starts
/// it, both in the background, and it keeps its place in the list. A
/// built-in extension has nothing to start again: only its hooks go unused.
/// False when there is no such row or it already stands so.
pub fn set_enabled(shared: &Arc<Shared>, index: usize, on: bool) -> bool {
    let clicked = crate::ext_host::with_host(shared, |h| {
        let e = h.extensions.get_mut(index).filter(|e| e.enabled != on)?;
        e.enabled = on;
        let name = e.hooks.extension_name().to_string();
        let running = match e.hooks.run_state() {
            RunState::Changing => return Some((name, None)),
            RunState::Running if on || e.source.is_none() => return Some((name, None)),
            RunState::Running => true,
            RunState::Off => false,
        };
        let key = crate::ext_host::extension_key(e);
        if let Some(data) = e.hooks.extension_data() {
            h.saved_data.insert(key.clone(), data);
        }
        let saved = h.saved_data.get(&key).cloned();
        let row = Arc::new(StandIn {
            name: name.clone(),
            changing: true.into(),
            stopping: webprobe_support::sync::Mutex::new(running.then(|| Arc::clone(&e.hooks))),
        });
        e.hooks = row.clone();
        Some((name, Some((row, key, saved))))
    });
    let Some((name, work)) = clicked else {
        return false;
    };
    let word = if on { "enabled" } else { "disabled" };
    shared.log(&format!("Extension {name} {word}"));
    if let Some((row, key, saved)) = work {
        let shared = Arc::clone(shared);
        crate::util::spawn_contained("ext_switch", move || {
            stop_replaced(&shared, &row, &key, saved.as_ref());
            follow_switch(&shared, &row, false);
            shared.wake();
        });
    }
    true
}

/// Unload the extension `row` took the place of, and keep the data its
/// unloading handler saved, unless what was `saved` at the click is no
/// longer there (another project was opened meanwhile).
fn stop_replaced(shared: &Shared, row: &StandIn, key: &str, saved: Option<&serde_json::Value>) {
    let Some(old) = row.stopping.lock().clone() else {
        return;
    };
    old.unload();
    if let Some(data) = old.extension_data() {
        crate::ext_host::with_host(shared, |h| {
            if h.saved_data.get(key) == saved {
                h.saved_data.insert(key.to_string(), data);
            }
        });
    }
    let held = row.stopping.lock().take();
    drop((held, old));
}

/// Start the extension `row` stands for as long as its switch is on, until
/// it runs, fails to start, is switched off or is gone from the list.
/// `startup`: as in [`start`].
fn follow_switch(shared: &Arc<Shared>, row: &Arc<StandIn>, startup: bool) {
    let hooks: Hooks = row.clone();
    let place = |h: &crate::ext_host::ExtensionHost| {
        h.extensions
            .iter()
            .position(|e| Arc::ptr_eq(&e.hooks, &hooks))
    };
    loop {
        let wanted = crate::ext_host::with_host(shared, |h| {
            let e = &h.extensions[place(h)?];
            if !e.enabled {
                row.changing
                    .store(false, std::sync::atomic::Ordering::SeqCst);
                return None;
            }
            Some((e.source.clone()?, e.launch.headless))
        });
        let Some((item, headless)) = wanted else {
            return;
        };
        let item = Installed {
            enabled: true,
            ..item
        };
        if item.auto_reload {
            watch_for_changes(shared);
        }
        // A panic is a failed start too: the row must not stay "changing".
        let started = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            start_with(&item, shared, startup, headless).map_err(|e| e.to_string())
        }))
        .unwrap_or_else(|_| Err("the loader stopped without a result".into()));
        let what = format!("{} {}", item.kind.label(), item.source);
        match started {
            Ok(mut fresh) => {
                let name = fresh.hooks.extension_name().to_string();
                let unwanted = crate::ext_host::with_host(shared, |h| {
                    match place(h).filter(|&at| h.extensions[at].enabled) {
                        Some(at) => {
                            // Auto-reload may have been switched meanwhile.
                            fresh.source = h.extensions[at].source.take();
                            h.extensions[at] = fresh;
                            None
                        }
                        None => Some(fresh),
                    }
                });
                if unwanted.is_none() {
                    shared.log(&format!("Extension loaded: {name} ({what})"));
                    return;
                }
                // Unloaded outside the host lock, then the switch is read
                // again.
                drop(unwanted);
            }
            Err(e) => {
                shared.log(&format!("Extension failed to load ({what}): {e}"));
                let listed = crate::ext_host::with_host(shared, |h| {
                    let at = place(h).filter(|&at| h.extensions[at].enabled)?;
                    let source = h.extensions.remove(at).source?;
                    h.not_loaded.push(Installed {
                        enabled: true,
                        ..source
                    });
                    Some(())
                });
                if listed.is_some() {
                    return;
                }
            }
        }
    }
}

/// Start the extensions of `list`, as `settings` say. With "Automatically reload
/// extensions on startup" off (#1009), every extension is listed as not
/// loaded and none is started. One that is switched off is listed in its
/// place and not started (#1796).
pub fn load_all_with(
    shared: &Arc<Shared>,
    list: InstalledList,
    settings: &webprobe_support::ext::ExtSettings,
) {
    load_all_then(shared, list, settings, |_| ());
}

/// [`load_all_with`], and `then` once each extension has been started; not
/// when there is none to start.
fn load_all_then(
    shared: &Arc<Shared>,
    list: InstalledList,
    settings: &webprobe_support::ext::ExtSettings,
    then: impl FnOnce(&Arc<Shared>) + Send + 'static,
) {
    // Entries this build does not understand are kept for the next save
    // before anything else can return early (F-25). A load error goes to
    // the host the same way, so every later save is refused instead of
    // overwriting the unreadable file (F-25 review).
    if let Some(reason) = &list.load_error {
        shared.log(&format!(
            "extensions.json could not be read ({reason}): no extensions loaded, and saving is refused until the file is fixed or removed"
        ));
    }
    crate::ext_host::with_host(shared, |h| {
        h.load_error = list.load_error.clone();
        h.unknown_entries.extend(list.unknown.clone());
    });
    if !list.unknown.is_empty() {
        shared.log(&format!(
            "{} installed extension entr{} in extensions.json this build does not understand (written by a newer WebProbe?): kept in the file, not loaded",
            list.unknown.len(),
            if list.unknown.len() == 1 { "y" } else { "ies" },
        ));
    }
    let list = list.known;
    if list.is_empty() {
        return;
    }
    if !settings.reload_on_startup {
        shared.log(&format!(
            "{} installed extension(s) not loaded: \"Automatically reload extensions on startup\" is off",
            list.len()
        ));
        crate::ext_host::with_host(shared, |h| h.not_loaded.extend(list));
        shared.wake();
        return;
    }
    let ask = crate::jdk::would_ask().then_some(|| {
        // Each start says for itself what came of it.
        let _ = crate::jdk::java_fetching();
    });
    start_all(shared, list, ask, then);
}

/// Start the remembered extensions in the background, one after another. With
/// `ask`, the user is to be asked for Java first: those that need it wait in
/// their places, and hold up neither the others nor a save (#1753). `then`
/// runs last, when each has been started.
fn start_all(
    shared: &Arc<Shared>,
    list: Vec<Installed>,
    ask: Option<impl FnOnce() + Send + 'static>,
    then: impl FnOnce(&Arc<Shared>) + Send + 'static,
) {
    let shared = Arc::clone(shared);
    crate::ext_host::with_host(&shared, |h| h.startup_loading = true);
    crate::util::spawn_contained("ext_store", move || {
        // Clears the flag even if a start panics (F-25 review): saves
        // must not stay refused until WebProbe restarts.
        let settles = SettlesOnDrop(Arc::clone(&shared));
        if list.iter().any(|i| i.enabled && i.auto_reload) {
            watch_for_changes(&shared);
        }
        let mut waiting = Vec::new();
        for item in list {
            if !item.enabled {
                crate::ext_host::with_host(&shared, |h| h.extensions.push(listed_only(&item)));
                continue;
            }
            if ask.is_some() && item.kind == Kind::Java {
                waiting.push(wait_in_place(&shared, &item));
                continue;
            }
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
        drop(settles);
        if let Some(ask) = ask
            && !waiting.is_empty()
        {
            ask();
            for row in waiting {
                follow_switch(&shared, &row, true);
                shared.wake();
            }
        }
        then(&shared);
    });
}

/// List `item` as an extension that is being started; [`follow_switch`] then
/// starts it in that place.
fn wait_in_place(shared: &Shared, item: &Installed) -> Arc<StandIn> {
    let row = Arc::new(StandIn {
        name: listed_name(item),
        changing: true.into(),
        stopping: Default::default(),
    });
    let hooks: Hooks = row.clone();
    let mut listed = listed_only(item);
    listed.hooks = hooks;
    listed.enabled = true;
    crate::ext_host::with_host(shared, |h| h.extensions.push(listed));
    row
}

/// Clears the startup-loading flag when the load loop ends, however it
/// ends (F-25 review).
struct SettlesOnDrop(Arc<Shared>);

impl Drop for SettlesOnDrop {
    fn drop(&mut self) {
        crate::ext_host::with_host(&self.0, |h| h.startup_loading = false);
        self.0.wake();
    }
}

/// What a batch run (`webprobe-headless`) asked to load before it starts
/// (#964): extension jars named on the command line, the installed list, and
/// Burp's `--disable-extensions` (or `WEBPROBE_NO_EXTENSIONS`), which wins
/// over both.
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
    /// list when asked for. Entries the list has switched off stay off: they
    /// are never started, so their code never runs.
    pub fn plan(&self, installed: Vec<Installed>) -> Vec<Installed> {
        if !self.is_requested() {
            return Vec::new();
        }
        let mut items: Vec<Installed> = self
            .jars
            .iter()
            .map(|jar| Installed {
                kind: Kind::Java,
                source: jar.clone(),
                ..Default::default()
            })
            .collect();
        if self.installed {
            items.extend(installed.into_iter().filter(|i| i.enabled));
        }
        items
    }

    /// Read what the request needs from disk once and make the plan: the
    /// note and the load then name the same extensions. A saved list that
    /// cannot be read is an error.
    pub fn prepare(&self) -> Result<Vec<Installed>, StoreError> {
        let installed = if self.is_requested() && self.installed {
            try_load()?.known
        } else {
            Vec::new()
        };
        Ok(self.plan(installed))
    }
}

/// The note printed before the run starts. Extension code is arbitrary code
/// in a JVM or a process: it can send requests of its own and open its own
/// connections, and WebProbe's scope and upstream-proxy settings do not
/// restrict what it does with the network. `None` when nothing is planned.
pub fn egress_note(plan: &[Installed]) -> Option<String> {
    if plan.is_empty() {
        return None;
    }
    let mut note = String::from(
        "Loading extensions for this run. Extension code can send requests of its own and \
         open its own connections; WebProbe's scope and upstream proxy rules do not \
         restrict what it sends.\n",
    );
    for item in plan {
        note.push_str(&format!("  {} {}\n", item.kind.label(), item.source));
    }
    Some(note)
}

/// Load a plan and wait for it: each extension is started in turn, all
/// within `timeout` (what the first use of Java needs is done before and has a
/// limit of its own), and always without a window (a batch run never opens
/// one). `Ok` lists the names that loaded; `Err` lists every extension that
/// did not (a missing file, a load error, a timeout), so the caller can stop
/// before any traffic is sent. An extension that is still starting when the
/// time is up is stopped when it finishes (its child JVM or process is
/// killed when it is dropped).
pub fn load_headless(
    shared: &Arc<Shared>,
    plan: &[Installed],
    timeout: Duration,
) -> Result<Vec<String>, Vec<String>> {
    let mut names = Vec::new();
    // A jar that is not a file is known before anything starts: report every
    // such path at once and start nothing.
    let mut failures: Vec<String> = plan
        .iter()
        .filter(|i| i.kind == Kind::Java && !std::path::Path::new(i.source.trim()).is_file())
        .map(|i| format!("{} {}: not a file", i.kind.label(), i.source))
        .collect();
    if !failures.is_empty() {
        return Err(failures);
    }
    // #1002: installed extensions with auto-reload reload in a long batch
    // run (headless proxy) too.
    if plan.iter().any(|i| i.auto_reload) {
        watch_for_changes(shared);
    }
    restart_when_stopped(shared);
    if let Some(item) = plan.iter().find(|i| i.kind == Kind::Java)
        && let Err(e) = prepare_java()
    {
        return Err(vec![format!("{} {}: {e}", item.kind.label(), item.source)]);
    }
    // From here on the time is the extensions' own.
    let deadline = std::time::Instant::now() + timeout;
    for item in plan {
        let what = format!("{} {}", item.kind.label(), item.source);
        let (tx, rx) = std::sync::mpsc::channel();
        let (sh, it) = (Arc::clone(shared), item.clone());
        crate::util::spawn_contained("ext_load", move || {
            // A send to a receiver that gave up fails and drops the loaded
            // extension here, which kills its child.
            let _ = tx.send(start_with(&it, &sh, true, true).map_err(|e| e.to_string()));
        });
        match rx.recv_timeout(deadline.saturating_duration_since(std::time::Instant::now())) {
            Ok(Ok(ext)) => {
                names.push(ext.hooks.extension_name().to_string());
                crate::ext_host::with_host(shared, |h| h.extensions.push(ext));
            }
            Ok(Err(e)) => failures.push(format!("{what}: {e}")),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                failures.push(format!(
                    "{what}: did not load within {} s",
                    timeout.as_secs()
                ));
                // Give the start a moment to end, so what it started is
                // stopped before the caller exits.
                if let Ok(Ok(ext)) = rx.recv_timeout(Duration::from_secs(10)) {
                    drop(ext);
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                failures.push(format!("{what}: the loader stopped without a result"));
            }
        }
        // The first failure ends the run; later extensions are not started
        // for a run that will not go on.
        if !failures.is_empty() {
            break;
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
    then: impl FnOnce(&Arc<Shared>) + Send + 'static,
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
    // An empty value is "no jar", not a jar named "" (a harness that clears
    // the variable for a control run sets it that way).
    if let Some(ext_jar) = env("WEBPROBE_EXT_JAR").filter(|jar| !jar.trim().is_empty()) {
        let opts = crate::ext_host::SidecarOptions {
            startup: true,
            ..crate::ext_host::SidecarOptions::for_this_session()
        };
        // This runs before there is a window to ask for Java in, so it must
        // not wait for an answer (#1753).
        let loaded = crate::jdk::java_or_ask()
            .map_err(|e| e.to_string())
            .and_then(|_| {
                crate::ext_host::JavaSidecar::spawn_opts(
                    &ext_jar,
                    Some(crate::ext_calls::host_link(shared)),
                    opts,
                )
                .map_err(|e| e.to_string())
            });
        match loaded {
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
        let settings = webprobe_support::ext::load_ext_settings();
        load_all_then(shared, load(), &settings, then);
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
        // or Wasm manifest path is used as it is.
        let filled = match self.kind {
            Kind::Process => self
                .command
                .replace("{dir}", &format!("'{}'", d.replace('\'', "'\\''"))),
            Kind::Java | Kind::Wasm => self.command.replace("{dir}", &d),
        };
        Installed {
            kind: self.kind,
            source: filled,
            ..Default::default()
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
        return crate::paths::program_in(std::path::Path::new(""), program).is_some();
    }
    std::env::var_os("PATH").is_some_and(|path| {
        std::env::split_paths(&path).any(|d| crate::paths::program_in(&d, program).is_some())
    })
}

/// [`program_available`] for what a Java extension or a catalogue entry
/// requires: "java" is whatever the sidecar would start (configured,
/// JAVA_HOME, PATH or downloaded), not only what is on PATH.
pub fn requirement_available(requirement: &str) -> bool {
    if requirement == "java" {
        return crate::paths::java().is_ok();
    }
    program_available(requirement)
}

/// The runtime an installed extension depends on: the process command's
/// program, or java for a Montoya jar. A Wasm extension's runtime is the
/// wasmtime embedded in WebProbe, so there is nothing to find on PATH.
pub fn runtime_of(item: &Installed) -> Option<String> {
    match item.kind {
        Kind::Java => Some("java".into()),
        Kind::Process => Some(
            split_command(&item.source)
                .into_iter()
                .next()
                .unwrap_or_default(),
        ),
        Kind::Wasm => None,
    }
}

#[cfg(test)]
mod tests {
    /// #1009: with "Automatically reload extensions on startup" off, the
    /// installed extensions are listed as not loaded and none is started.
    #[test]
    fn startup_reload_off_lists_without_loading() {
        let shared = Arc::new(Shared::in_memory());
        let item = Installed {
            kind: Kind::Process,
            source: "/nonexistent/wp-ext-should-not-start".into(),
            enabled: true,
            ..serde_json::from_value(serde_json::json!({"kind": "process", "source": ""})).unwrap()
        };
        let off = ExtSettings {
            reload_on_startup: false,
            ..Default::default()
        };
        load_all_with(
            &shared,
            InstalledList {
                known: vec![item.clone()],
                unknown: Vec::new(),
                ..Default::default()
            },
            &off,
        );
        let (loaded, not_loaded) =
            crate::ext_host::with_host(&shared, |h| (h.extensions.len(), h.not_loaded.clone()));
        assert_eq!(loaded, 0);
        assert_eq!(not_loaded, [item]);
        assert!(
            ExtSettings::default().reload_on_startup,
            "Burp's default is on"
        );
    }

    use super::*;

    /// #881: a fake extension that counts how often it was unloaded.
    struct CountsUnloads(std::sync::atomic::AtomicUsize);

    impl webprobe_support::ext::ProxyHooks for CountsUnloads {
        fn extension_name(&self) -> &str {
            "counts unloads"
        }
        fn unload(&self) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[test]
    fn unload_all_unloads_every_extension_and_keeps_the_list() {
        let shared = Shared::in_memory();
        let a = Arc::new(CountsUnloads(Default::default()));
        let b = Arc::new(CountsUnloads(Default::default()));
        crate::ext_host::with_host(&shared, |h| {
            for x in [&a, &b] {
                let mut e = LoadedExtension::new(CountsUnloads(Default::default()));
                e.hooks = x.clone();
                h.extensions.push(e);
            }
        });
        unload_all(&shared);
        let n = |x: &CountsUnloads| x.0.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!((n(&a), n(&b)), (1, 1));
        // The list stays, so the extension list saved after this is whole.
        crate::ext_host::with_host(&shared, |h| assert_eq!(h.extensions.len(), 2));
    }

    /// #1796: a process extension that appends its name to `ran` when its
    /// code runs, waits for the file `gate` (when given), then registers.
    struct Marked {
        dir: PathBuf,
        ran: PathBuf,
    }

    impl Marked {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("wp-ext-off-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let ran = dir.join("ran.txt");
            Marked { dir, ran }
        }

        fn item(&self, name: &str, enabled: bool, gate: Option<&std::path::Path>) -> Installed {
            let script = self.dir.join(format!("{name}.py"));
            let lit = |p: &std::path::Path| serde_json::json!(p.display().to_string()).to_string();
            let wait = gate.map_or(String::new(), |g| {
                format!("while not os.path.exists({}): time.sleep(0.01)\n", lit(g))
            });
            std::fs::write(
                &script,
                format!(
                    "import json,os,sys,time\nopen({},'a').write('{name}\\n')\n{wait}print(json.dumps({{'type':'register','name':'{name}','hooks':[]}}),flush=True)\nfor _ in sys.stdin: pass\n",
                    lit(&self.ran)
                ),
            )
            .unwrap();
            Installed {
                kind: Kind::Process,
                source: format!("python3 -I '{}'", script.display()),
                enabled,
                ..Default::default()
            }
        }

        /// The names of the extensions whose code ran, in order.
        fn ran(&self) -> Vec<String> {
            let text = std::fs::read_to_string(&self.ran).unwrap_or_default();
            text.lines().map(str::to_string).collect()
        }
    }

    impl Drop for Marked {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn no_python() -> bool {
        use std::io::Write as _;
        let missing = !program_available("python3");
        if missing {
            let _ = writeln!(std::io::stderr(), "skipping: no python3");
        }
        missing
    }

    fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
        let (_keep, tick) = std::sync::mpsc::channel::<()>();
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while !done() {
            assert!(std::time::Instant::now() < deadline, "timed out: {what}");
            let _ = tick.recv_timeout(Duration::from_millis(10));
        }
    }

    fn load_and_wait(shared: &Arc<Shared>, list: &InstalledList) {
        load_all_with(shared, list.clone(), &ExtSettings::default());
        wait_for("the startup load", || !current(shared).loading);
    }

    fn names(shared: &Shared) -> Vec<String> {
        crate::ext_host::with_host(shared, |h| {
            h.extensions
                .iter()
                .map(|e| e.hooks.extension_name().to_string())
                .collect()
        })
    }

    fn state(shared: &Shared, index: usize) -> RunState {
        crate::ext_host::with_host(shared, |h| h.extensions[index].hooks.run_state())
    }

    /// A list of `a` (on), `b` (off, with everything an entry can carry),
    /// `c` (on) and an entry of a newer build.
    fn three(m: &Marked, gate: Option<&std::path::Path>) -> InstalledList {
        InstalledList {
            known: vec![
                m.item("a", true, None),
                Installed {
                    auto_reload: true,
                    routing: OutputRouting {
                        output: OutputTo::File,
                        output_file: m.dir.join("out.txt").display().to_string(),
                        ..Default::default()
                    },
                    ..m.item("b", false, gate)
                },
                m.item("c", true, None),
            ],
            unknown: vec![serde_json::json!({"kind": "future", "source": "x"})],
            ..Default::default()
        }
    }

    /// #1796: an extension saved as switched off is listed in its place at
    /// start-up, but its code does not run, and the saved list is as before.
    #[test]
    fn startup_lists_a_switched_off_extension_without_running_it() {
        if no_python() {
            return;
        }
        let m = Marked::new("startup");
        let list = three(&m, None);
        let shared = Shared::in_memory();
        load_and_wait(&shared, &list);
        assert_eq!(m.ran(), ["a", "c"], "b is switched off");
        assert_eq!(names(&shared), ["a", &list.known[1].source, "c"]);
        crate::ext_host::with_host(&shared, |h| {
            assert!(!h.extensions[1].enabled);
            assert!(h.not_loaded.is_empty(), "switched off is not a failure");
            assert_eq!(h.active().len(), 2);
        });
        assert_eq!(current(&shared), list);
    }

    /// #1753: an extension that waits for Java keeps its place and what is
    /// saved of it, and holds up neither the others nor the end of the start.
    #[test]
    fn an_extension_that_waits_for_java_holds_up_no_other() {
        if no_python() {
            return;
        }
        let m = Marked::new("java-wait");
        let jar = Installed {
            kind: Kind::Java,
            source: m.dir.join("needs.jar").display().to_string(),
            enabled: true,
            ..Default::default()
        };
        let list = vec![jar, m.item("a", true, None)];
        let shared = Shared::in_memory();
        let (answer, asked) = std::sync::mpsc::channel::<()>();
        let ask = move || {
            let _ = asked.recv();
        };
        start_all(&shared, list.clone(), Some(ask), |_| ());
        wait_for("the others", || !current(&shared).loading);
        assert_eq!(names(&shared), ["needs.jar", "a"]);
        assert_eq!(state(&shared, 0), RunState::Changing);
        assert_eq!(current(&shared).known, list);
        // Switched off while it waits, it is not started after the answer.
        assert!(set_enabled(&shared, 0, false));
        answer.send(()).unwrap();
        wait_for("the switch", || state(&shared, 0) == RunState::Off);
        assert_eq!(names(&shared), ["needs.jar", "a"]);
        crate::ext_host::with_host(&shared, |h| assert!(h.not_loaded.is_empty()));
    }

    /// #1796: switched on it starts, switched off it stops, each time in its
    /// place in the list and in extensions.json.
    #[test]
    fn the_switch_starts_and_stops_an_extension_in_its_place() {
        if no_python() {
            return;
        }
        let m = Marked::new("switch");
        let mut list = three(&m, None);
        let shared = Shared::in_memory();
        load_and_wait(&shared, &list);
        assert!(set_enabled(&shared, 1, true));
        wait_for("b to start", || names(&shared) == ["a", "b", "c"]);
        assert_eq!(state(&shared, 1), RunState::Running);
        assert_eq!(m.ran(), ["a", "c", "b"]);
        list.known[1].enabled = true;
        assert_eq!(current(&shared), list);

        let running =
            crate::ext_host::with_host(&shared, |h| Arc::downgrade(&h.extensions[1].hooks));
        assert!(set_enabled(&shared, 1, false));
        list.known[1].enabled = false;
        assert_eq!(current(&shared), list, "a save right after the click");
        wait_for("b to stop", || state(&shared, 1) == RunState::Off);
        assert!(running.upgrade().is_none(), "its process is gone");
        assert_eq!(names(&shared), ["a", "b", "c"], "it keeps its name");
        assert_eq!(current(&shared), list);
        assert!(set_enabled(&shared, 1, true));
        wait_for("b to start again", || {
            state(&shared, 1) == RunState::Running
        });
        assert_eq!(m.ran(), ["a", "c", "b", "b"]);
    }

    /// #1796: clicks while it starts never start it twice, and the last one
    /// counts; moved meanwhile, it lands where its row is.
    #[test]
    fn clicks_while_an_extension_starts_do_not_start_it_twice() {
        if no_python() {
            return;
        }
        let m = Marked::new("clicks");
        let gate = m.dir.join("gate");
        let shared = Shared::in_memory();
        load_and_wait(&shared, &three(&m, Some(&gate)));
        assert!(set_enabled(&shared, 1, true));
        wait_for("b's code to run", || m.ran().len() == 3);
        for on in [false, true] {
            assert!(set_enabled(&shared, 1, on));
            assert!(!set_enabled(&shared, 1, on), "already so");
            assert_eq!(state(&shared, 1), RunState::Changing);
        }
        crate::ext_host::with_host(&shared, |h| {
            assert_eq!(h.active().len(), 2, "not in use before it runs");
            h.extensions.swap(0, 1);
        });
        std::fs::write(&gate, "").unwrap();
        wait_for("b to start", || names(&shared) == ["b", "a", "c"]);
        assert_eq!(m.ran(), ["a", "c", "b"], "started once");

        // Switched off while it starts: it does not stay running.
        assert!(set_enabled(&shared, 0, false));
        wait_for("b to stop", || state(&shared, 0) == RunState::Off);
        std::fs::remove_file(&gate).unwrap();
        assert!(set_enabled(&shared, 0, true));
        wait_for("b's code to run", || m.ran().len() == 4);
        assert!(set_enabled(&shared, 0, false));
        std::fs::write(&gate, "").unwrap();
        wait_for("b to settle", || state(&shared, 0) == RunState::Off);
        assert!(!current(&shared).known[0].enabled);
    }

    /// #1796: removed while it starts, it is stopped and does not come back.
    #[test]
    fn an_extension_removed_while_it_starts_does_not_come_back() {
        if no_python() {
            return;
        }
        let m = Marked::new("removed");
        let gate = m.dir.join("gate");
        let shared = Shared::in_memory();
        load_and_wait(&shared, &three(&m, Some(&gate)));
        assert!(set_enabled(&shared, 1, true));
        wait_for("b's code to run", || m.ran().len() == 3);
        let row = crate::ext_host::with_host(&shared, |h| h.extensions.remove(1));
        std::fs::write(&gate, "").unwrap();
        // The worker holds the row's stand-in until it is done.
        wait_for("the start to end", || Arc::strong_count(&row.hooks) == 1);
        assert_eq!(names(&shared), ["a", "c"]);
        assert_eq!(current(&shared).known.len(), 2);
    }

    /// #1796: a start that fails is listed as not loaded, with the reason in
    /// the event log, and stays in the saved list.
    #[test]
    fn a_failed_switch_on_is_reported_and_stays_saved() {
        let shared = Shared::in_memory();
        let broken = item(Kind::Process, "/nonexistent/wp-ext-off", false);
        load_and_wait(
            &shared,
            &InstalledList {
                known: vec![broken.clone()],
                ..Default::default()
            },
        );
        assert_eq!(names(&shared), [broken.source.as_str()]);
        assert!(set_enabled(&shared, 0, true));
        wait_for("the start to fail", || names(&shared).is_empty());
        let on = Installed {
            enabled: true,
            ..broken
        };
        let on = [on];
        crate::ext_host::with_host(&shared, |h| assert_eq!(h.not_loaded, on));
        assert_eq!(current(&shared).known, on);
        let log = shared.events.lock().join("\n");
        assert!(
            log.contains("Extension failed to load (")
                && log.contains("cannot start /nonexistent/wp-ext-off"),
            "{log}"
        );
    }

    /// An extension whose unloading handler saves data and takes its time.
    struct SlowUnload {
        go: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
        data: std::sync::Mutex<u32>,
    }

    impl webprobe_support::ext::ProxyHooks for SlowUnload {
        fn extension_name(&self) -> &str {
            "slow"
        }
        fn unload(&self) {
            let _ = self
                .go
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(30));
            *self.data.lock().unwrap() = 2;
        }
        fn extension_data(&self) -> Option<serde_json::Value> {
            Some(serde_json::json!({"n": *self.data.lock().unwrap()}))
        }
    }

    /// #1796: a slow unload holds up neither the caller nor the host, and
    /// the data the extension saved, its unloading handler's included, stays
    /// in the project.
    #[test]
    fn switching_off_does_not_wait_and_keeps_the_extensions_data() {
        let shared = Shared::in_memory();
        let (go, gone) = std::sync::mpsc::channel();
        let mut e = LoadedExtension::new(SlowUnload {
            go: std::sync::Mutex::new(gone),
            data: std::sync::Mutex::new(1),
        });
        let src = item(Kind::Process, "slow", true);
        e.source = Some(src.clone());
        crate::ext_host::with_host(&shared, |h| h.extensions.push(e));
        assert!(set_enabled(&shared, 0, false));
        // Here the unload is still waiting for `go`.
        let saved = |shared: &Shared| {
            crate::ext_host::with_host(shared, |h| h.data_to_save()["slow"].clone())
        };
        assert_eq!(state(&shared, 0), RunState::Changing);
        assert_eq!(saved(&shared)["n"], 1);
        assert!(!current(&shared).known[0].enabled);
        go.send(()).unwrap();
        wait_for("it to stop", || state(&shared, 0) == RunState::Off);
        assert_eq!(saved(&shared)["n"], 2);
    }

    /// #1796: a built-in extension has nothing to start again, so its switch
    /// only stops its hooks being used.
    #[test]
    fn a_built_in_extension_keeps_running_when_switched_off() {
        let shared = Shared::in_memory();
        let hooks = Arc::new(CountsUnloads(Default::default()));
        let mut e = LoadedExtension::new(crate::ext_host::ExampleHeaderExtension);
        e.hooks = hooks.clone();
        crate::ext_host::with_host(&shared, |h| h.extensions.push(e));
        for on in [false, true] {
            assert!(set_enabled(&shared, 0, on));
            assert_eq!(state(&shared, 0), RunState::Running);
            let active = crate::ext_host::with_host(&shared, |h| h.active().len());
            assert_eq!(active, usize::from(on));
        }
        assert_eq!(hooks.0.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(!set_enabled(&shared, 5, true), "no such row");
    }

    /// #1796: neither a changed file nor an update of a switched-off
    /// extension (a BApp Store install keeps the switch) starts it.
    #[test]
    fn nothing_else_starts_a_switched_off_extension() {
        if no_python() {
            return;
        }
        let m = Marked::new("others");
        let shared = Shared::in_memory();
        load_and_wait(&shared, &three(&m, None));
        let mut watches = std::collections::HashMap::new();
        for step in 0..4 {
            assert_eq!(reload_changed(&shared, &mut watches), 0, "step {step}");
            let script = m.dir.join("b.py");
            let text = std::fs::read_to_string(&script).unwrap();
            if step == 0 {
                std::fs::write(&script, text + "# changed\n").unwrap();
            }
        }
        let (tx, rx) = std::sync::mpsc::channel();
        start_in_background(&shared, m.item("d", false, None), move |r| {
            tx.send(r).unwrap();
        });
        rx.recv_timeout(Duration::from_secs(30)).unwrap().unwrap();
        assert_eq!(m.ran(), ["a", "c"]);
        assert_eq!(state(&shared, 3), RunState::Off);
        assert!(!current(&shared).known[3].enabled);
    }

    fn jar_request(jars: &[&str]) -> HeadlessExtensions {
        HeadlessExtensions {
            jars: jars.iter().map(|j| j.to_string()).collect(),
            ..Default::default()
        }
    }

    fn item(kind: Kind, source: &str, enabled: bool) -> Installed {
        Installed {
            kind,
            source: source.into(),
            enabled,
            ..Default::default()
        }
    }

    /// #964: a default headless run requests nothing, prints no note and loads nothing.
    #[test]
    fn a_default_headless_run_requests_no_extension() {
        let none = HeadlessExtensions::default();
        assert!(!none.is_requested());
        let plan = none.plan(vec![item(Kind::Java, "/x/b.jar", true)]);
        assert!(plan.is_empty());
        assert_eq!(egress_note(&plan), None);
        let shared = Shared::in_memory();
        assert_eq!(
            load_headless(&shared, &plan, Duration::from_secs(1)),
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
        assert!(
            request
                .plan(vec![item(Kind::Java, "/x/b.jar", true)])
                .is_empty()
        );
        assert_eq!(request.prepare(), Ok(Vec::new()));
    }

    /// An installed entry the list has switched off is not started: its code
    /// must not run.
    #[test]
    fn a_switched_off_installed_extension_is_not_planned() {
        let mut request = jar_request(&["/x/a.jar"]);
        request.installed = true;
        let plan = request.plan(vec![
            item(Kind::Java, "/x/on.jar", true),
            item(Kind::Process, "python3 off.py", false),
        ]);
        let sources: Vec<&str> = plan.iter().map(|i| i.source.as_str()).collect();
        assert_eq!(sources, ["/x/a.jar", "/x/on.jar"]);
        // Without --installed-extensions the list is not used at all.
        let jars_only = jar_request(&["/x/a.jar"]);
        assert_eq!(
            jars_only
                .plan(vec![item(Kind::Java, "/x/on.jar", true)])
                .len(),
            1
        );
    }

    /// The note names every extension that will load, and says what the
    /// extension can do: scope and upstream rules do not restrain it.
    #[test]
    fn the_egress_note_names_every_planned_extension_and_what_it_can_do() {
        let plan = vec![
            item(Kind::Java, "/x/a.jar", true),
            item(Kind::Process, "python3 ext.py", true),
        ];
        let note = egress_note(&plan).expect("a note");
        for needle in [
            "/x/a.jar",
            "python3 ext.py",
            "requests of its own",
            "own connections",
            "do not restrict",
        ] {
            assert!(note.contains(needle), "{needle}: {note}");
        }
        assert!(!note.contains("go through"), "{note}");
    }

    /// A path that is not a file fails loudly and names itself; nothing loads
    /// and the run does not go on to the next extension.
    #[test]
    fn a_missing_or_broken_extension_is_reported_not_skipped() {
        let shared = Shared::in_memory();
        let missing = jar_request(&["/no/such/ext.jar", "/no/such/other.jar"]).plan(Vec::new());
        let failures = load_headless(&shared, &missing, Duration::from_secs(30)).unwrap_err();
        assert_eq!(
            failures.len(),
            2,
            "every missing path is named: {failures:?}"
        );
        assert!(
            failures[0].contains("/no/such/ext.jar: not a file"),
            "{failures:?}"
        );
        assert!(
            failures[1].contains("/no/such/other.jar: not a file"),
            "{failures:?}"
        );
        let dir = std::env::temp_dir().join(format!("wp-hl-ext-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let text = dir.join("not-a-jar.jar");
        std::fs::write(&text, "this is not a jar").unwrap();
        let broken = jar_request(&[text.to_str().unwrap()]).plan(Vec::new());
        let failures = load_headless(&shared, &broken, Duration::from_secs(30)).unwrap_err();
        assert!(failures[0].contains("not-a-jar.jar"), "{failures:?}");
        crate::ext_host::with_host(&shared, |h| assert!(h.extensions.is_empty()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn disable_extensions_blocks_all_startup_sources() {
        let shared = Shared::in_memory();
        let env = |key: &str| panic!("disabled extensions must not inspect startup source {key}");
        load_startup_extensions(&shared, true, env, |_| ());
        crate::ext_host::with_host(&shared, |host| assert!(host.extensions.is_empty()));
        assert!(!shared.events.lock().iter().any(|e| e.contains("extension")));
    }

    /// #1071: an empty WEBPROBE_EXT_JAR starts no sidecar and logs no failure.
    #[test]
    fn an_empty_extension_jar_variable_loads_nothing() {
        let shared = Shared::in_memory();
        let env = |key: &str| match key {
            "WEBPROBE_EXT_JAR" => Some("  ".into()),
            "WEBPROBE_NO_EXTENSIONS" => Some("1".into()),
            _ => None,
        };
        load_startup_extensions(&shared, false, env, |_| ());
        crate::ext_host::with_host(&shared, |host| assert!(host.extensions.is_empty()));
        assert!(!shared.events.lock().iter().any(|e| e.contains("Sidecar")));
    }

    #[test]
    fn enabled_startup_can_load_example_hook() {
        let shared = Shared::in_memory();
        let env = |key: &str| match key {
            "WEBPROBE_EXT_TEST" | "WEBPROBE_NO_EXTENSIONS" => Some("1".into()),
            _ => None,
        };
        load_startup_extensions(&shared, false, env, |_| ());
        crate::ext_host::with_host(&shared, |host| assert_eq!(host.extensions.len(), 1));
    }

    /// The saved list: absent is empty, a broken one is an error, not empty.
    #[test]
    fn an_unreadable_saved_list_is_an_error_not_an_empty_list() {
        let dir = std::env::temp_dir().join(format!("wp-try-load-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("extensions.json");
        assert_eq!(
            try_load_from(&file),
            Ok(InstalledList::default()),
            "no file: nothing installed"
        );
        std::fs::write(&file, "{ not json").unwrap();
        assert!(matches!(try_load_from(&file), Err(StoreError::Parse(_))));
        let list = vec![item(Kind::Java, "/x/a.jar", true)];
        std::fs::write(&file, serde_json::to_string(&list).unwrap()).unwrap();
        assert_eq!(
            try_load_from(&file),
            Ok(InstalledList {
                known: list,
                unknown: Vec::new(),
                ..Default::default()
            })
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// F-25: an entry a newer build wrote (a kind or fields this build does
    /// not know) is not a whole-file error for the desktop load, and saving
    /// the list writes it back verbatim instead of dropping it.
    #[test]
    fn entries_from_a_newer_build_are_kept_and_rewritten_verbatim() {
        let dir = std::env::temp_dir().join(format!("wp-ext-unknown-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("extensions.json");
        let future = serde_json::json!({
            "kind": "wasm",
            "source": "/x/sample.wasm",
            "enabled": true,
            "grants": ["log"]
        });
        let list = vec![item(Kind::Java, "/x/a.jar", true)];
        let mut entries: Vec<serde_json::Value> = list
            .iter()
            .map(serde_json::to_value)
            .collect::<Result<_, _>>()
            .unwrap();
        entries.push(future.clone());
        std::fs::write(&file, serde_json::to_string(&entries).unwrap()).unwrap();

        let read = load_from(&file);
        assert_eq!(read.known, list);
        assert_eq!(read.unknown, vec![future.clone()], "kept verbatim");

        // Saving after a change to a known entry keeps the unknown entry.
        let mut changed = read.clone();
        changed.known[0].enabled = false;
        save_to(&file, &changed).unwrap();
        let reread = load_from(&file);
        assert!(!reread.known[0].enabled);
        assert_eq!(reread.unknown, vec![future.clone()]);
        let on_disk: Vec<serde_json::Value> =
            serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
        assert_eq!(on_disk.last(), Some(&future), "verbatim on disk");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// F-25: the same tolerance covers fields this build does not know, and
    /// a batch run still refuses a list it can only partially understand.
    #[test]
    fn unknown_fields_keep_the_entry_aside_and_batches_refuse_a_subset() {
        let dir = std::env::temp_dir().join(format!("wp-ext-fields-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("extensions.json");
        let entries = vec![
            serde_json::json!({"kind": "process", "source": "/x/a.py"}),
            serde_json::json!({"kind": "process", "source": "/x/b.py", "future_field": 1}),
        ];
        std::fs::write(&file, serde_json::to_string(&entries).unwrap()).unwrap();
        let read = load_from(&file);
        assert_eq!(read.known.len(), 1, "the entry this build knows");
        assert_eq!(read.unknown, vec![entries[1].clone()]);
        assert!(
            matches!(try_load_from(&file), Err(StoreError::Parse(_))),
            "a batch must not quietly start with a subset"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// F-25 review finding 1: a whole-file parse failure must not become
    /// an empty list the next save writes over the file.
    #[test]
    fn a_failed_load_refuses_to_save_over_the_file() {
        let dir = std::env::temp_dir().join(format!("wp-ext-failed-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("extensions.json");
        std::fs::write(&file, "{ not json").unwrap();

        let list = load_from(&file);
        assert!(list.known.is_empty() && list.unknown.is_empty());
        let reason = list.load_error.clone().expect("marked as a failed load");
        assert!(reason.contains("extensions.json"), "{reason}");

        let err = save_to(&file, &list).unwrap_err();
        assert!(matches!(err, StoreError::LoadFailed(_)), "{err}");
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            "{ not json",
            "the unreadable file is left exactly as it was"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A missing file is not a failed load: nothing was ever installed,
    /// and saving an empty list there is fine.
    #[test]
    fn a_missing_file_loads_empty_and_saves() {
        let dir = std::env::temp_dir().join(format!("wp-ext-missing-{}", std::process::id()));
        let file = dir.join("extensions.json");
        let list = load_from(&file);
        assert_eq!(list, InstalledList::default());
        assert!(list.load_error.is_none());
        save_to(&file, &list).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// F-25 review finding 2: while the startup load is still starting
    /// extensions in the background, a save would write only the entries
    /// started so far, so it is refused.
    #[test]
    fn a_save_during_the_startup_load_is_refused() {
        let shared = Shared::in_memory();
        crate::ext_host::with_host(&shared, |h| h.startup_loading = true);
        let list = current(&shared);
        assert!(list.loading);
        let dir = std::env::temp_dir().join(format!("wp-ext-loading-{}", std::process::id()));
        let file = dir.join("extensions.json");
        let err = save_to(&file, &list).unwrap_err();
        assert!(matches!(err, StoreError::LoadInProgress), "{err}");
        assert!(!file.exists(), "nothing was written");
        crate::ext_host::with_host(&shared, |h| h.startup_loading = false);
    }

    /// The startup load carries a failed read into the host, so the
    /// refusal above reaches the list `current` builds for a save.
    #[test]
    fn load_all_with_carries_a_load_error_into_saves() {
        let shared = Shared::in_memory();
        let failed = InstalledList::failed("test: unreadable".into());
        load_all_with(&shared, failed, &ExtSettings::default());
        let list = current(&shared);
        assert_eq!(list.load_error.as_deref(), Some("test: unreadable"));
        assert!(
            !list.loading,
            "an empty known list starts nothing, so loading is done"
        );
    }

    /// F-25 review note 4: the flag really clears when the background
    /// load finishes, even with every start failing (a moved jar), so a
    /// save stops being refused.
    #[test]
    fn startup_loading_clears_when_the_load_finishes() {
        let shared = Shared::in_memory();
        let item = item(Kind::Java, "/nonexistent/wp-ext-missing.jar", true);
        load_all_with(
            &shared,
            InstalledList {
                known: vec![item],
                ..Default::default()
            },
            &ExtSettings::default(),
        );
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            let loading = crate::ext_host::with_host(&shared, |h| h.startup_loading);
            if !loading {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the startup load did not finish in 30 s"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let failed = crate::ext_host::with_host(&shared, |h| h.not_loaded.len());
        assert_eq!(failed, 1, "the missing jar is kept as not loaded");
        assert!(!current(&shared).loading, "a save is allowed again");
    }

    #[test]
    fn command_lines_split_like_a_shell() {
        assert_eq!(
            split_command("python3 -I ext.py"),
            ["python3", "-I", "ext.py"]
        );
        assert_eq!(
            split_words(r#"  "/opt/My Ext/run" --name 'a b' x\ y "" "#, true),
            ["/opt/My Ext/run", "--name", "a b", "x y", ""]
        );
        // On Windows a path keeps its separators (#1801).
        assert_eq!(
            split_words(
                r#"C:\tools\ext.exe "C:\My Tools\a.py" 'it'\''s' \\srv\x"#,
                false
            ),
            [r"C:\tools\ext.exe", r"C:\My Tools\a.py", "it's", r"\\srv\x"]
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
        assert_eq!(runtime_of(&item).as_deref(), Some("python3"));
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
                ..Default::default()
            },
            Installed {
                kind: Kind::Java,
                source: "/x/b.jar".into(),
                enabled: false,
                routing: webprobe_support::ext::OutputRouting {
                    output: webprobe_support::ext::OutputTo::File,
                    output_file: "/tmp/out.txt".into(),
                    ..Default::default()
                },
                auto_reload: true,
            },
        ];
        let list = InstalledList {
            known: list,
            unknown: Vec::new(),
            ..Default::default()
        };
        save_to(&file, &list).unwrap();
        assert_eq!(load_from(&file), list);
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(text.contains("\"kind\": \"process\""), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #1002: a changed file reloads only once it has stayed the same for a
    /// tick; the first look only starts the watch.
    #[test]
    fn a_changed_file_reloads_once_it_settles() {
        use std::time::{Duration, UNIX_EPOCH};
        let t = |s| vec![Some((UNIX_EPOCH + Duration::from_secs(s), 10, 7))];
        let mut w = FileWatch::default();
        assert!(!w.step(t(1)), "first look");
        assert!(!w.step(t(1)), "unchanged");
        assert!(!w.step(t(2)), "changed: wait");
        assert!(!w.step(t(3)), "still changing");
        assert!(w.step(t(3)), "settled: reload");
        assert!(!w.step(t(3)), "once");
        // #1002 review: a deleted file is a change too (the reload then
        // fails and says so).
        assert!(!w.step(vec![None]), "deleted: wait");
        assert!(w.step(vec![None]), "deleted and settled: try the reload");
    }

    /// #1002 review: a failed reload is tried again while the file stays
    /// as it is, waiting longer each time, and logged only the first time.
    #[test]
    fn a_failed_reload_is_retried_with_a_growing_wait() {
        use std::time::{Duration, UNIX_EPOCH};
        let t = |s| vec![Some((UNIX_EPOCH + Duration::from_secs(s), 10, 7))];
        let mut w = FileWatch::default();
        w.step(t(1));
        w.step(t(2));
        assert!(w.step(t(2)));
        assert!(w.failed(), "the first failure is logged");
        let due = |w: &mut FileWatch| (1..=120).find(|_| w.step(t(2)));
        assert_eq!(due(&mut w), Some(RETRY_FIRST as usize));
        assert!(!w.failed(), "a retry's failure is not logged again");
        assert_eq!(due(&mut w), Some(2 * RETRY_FIRST as usize));
        // A new change starts over.
        assert!(!w.step(t(3)));
        assert!(w.step(t(3)));
        assert!(w.failed());
    }

    /// #1002 review: an edit that keeps the size and the modification time
    /// still changes the signature (the content hash), and a missing file
    /// stays in the list as None.
    #[test]
    fn the_signature_sees_content_and_missing_files() {
        let dir = std::env::temp_dir().join(format!("wp-ext-sig-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("ext.py");
        std::fs::write(&f, "print('a')\n").unwrap();
        let when = std::fs::metadata(&f).unwrap().modified().unwrap();
        let before = signature(std::slice::from_ref(&f));
        std::fs::write(&f, "print('b')\n").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&f)
            .unwrap()
            .set_modified(when)
            .unwrap();
        let after = signature(std::slice::from_ref(&f));
        assert_eq!(before[0].map(|s| (s.0, s.1)), after[0].map(|s| (s.0, s.1)));
        assert_ne!(before, after, "same size and time, other content");
        std::fs::remove_file(&f).unwrap();
        assert_eq!(signature(std::slice::from_ref(&f)), vec![None]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The watcher does not read a file again that looks the same, and does
    /// when it was only just written (#1801).
    #[test]
    fn a_file_that_looks_the_same_is_not_read_every_second() {
        let dir = std::env::temp_dir().join(format!("wp-ext-same-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let files = [dir.join("ext.py")];
        let write = |text: &str, age: u64| {
            std::fs::write(&files[0], text).unwrap();
            let file = std::fs::File::options()
                .write(true)
                .open(&files[0])
                .unwrap();
            let when = std::time::UNIX_EPOCH
                + std::time::Duration::from_secs(webprobe_support::util::now_secs() - age);
            file.set_modified(when).unwrap();
        };
        write("print('a')\n", 60);
        let before = signature(&files);
        // Only a read could tell the difference, and there is none.
        let mut known = before.clone();
        known[0].as_mut().unwrap().2 ^= 1;
        assert_eq!(signature_since(&files, &known), known);
        write("print('bb')\n", 60);
        assert_ne!(signature_since(&files, &before), before);
        write("print('a')\n", 0);
        let fresh = signature(&files);
        write("print('b')\n", 0);
        let changed = signature_since(&files, &fresh);
        assert_ne!(changed[0].map(|s| s.2), fresh[0].map(|s| s.2));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// #1847: started again in its place, still switched off, and not at all
    /// once it was removed.
    #[test]
    fn a_restarted_extension_takes_the_place_it_had() {
        if !program_available("python3") {
            use std::io::Write as _;
            let _ = writeln!(std::io::stderr(), "skipping: no python3");
            return;
        }
        let dir = std::env::temp_dir().join(format!("wp-ext-restart-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let shared = Arc::new(Shared::in_memory());
        for name in ["one", "two"] {
            let script = dir.join(format!("{name}.py"));
            let body = format!(
                "import json,sys\nprint(json.dumps({{'type':'register','name':'{name}','hooks':[]}}),flush=True)\nfor _ in sys.stdin: pass\n"
            );
            std::fs::write(&script, body).unwrap();
            let item = Installed {
                kind: Kind::Process,
                source: format!("python3 -I {}", script.display()),
                ..Default::default()
            };
            let mut ext = start_with(&item, &shared, true, true).expect("loads");
            ext.enabled = false;
            crate::ext_host::with_host(&shared, |h| h.extensions.push(ext));
        }
        let first = || crate::ext_host::with_host(&shared, |h| Arc::clone(&h.extensions[0].hooks));
        let old = first();
        assert_eq!(restart(&shared, &old), Ok(Some("one".into())));
        assert!(!Arc::ptr_eq(&old, &first()));
        crate::ext_host::with_host(&shared, |h| {
            let names: Vec<_> = h
                .extensions
                .iter()
                .map(|e| e.hooks.extension_name())
                .collect();
            assert_eq!(names, ["one", "two"]);
            assert!(!h.extensions[0].enabled);
        });
        assert_eq!(restart(&shared, &old), Ok(None), "it is not in the list");
        crate::ext_host::with_host(&shared, |h| h.extensions.clear());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// #1002 review: each loaded instance of the same file is reloaded in
    /// its own place, started the way it was first started.
    #[test]
    fn every_instance_reloads_and_keeps_its_launch_mode() {
        if !program_available("python3") {
            use std::io::Write as _;
            let _ = writeln!(std::io::stderr(), "skipping: no python3");
            return;
        }
        let dir = std::env::temp_dir().join(format!("wp-ext-dup-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("ext.py");
        let body = |name: &str| {
            format!(
                "import json,sys\nprint(json.dumps({{'type':'register','name':'{name}','hooks':[]}}),flush=True)\nfor _ in sys.stdin: pass\n"
            )
        };
        std::fs::write(&script, body("v1")).unwrap();
        let shared = Arc::new(Shared::in_memory());
        let item = Installed {
            kind: Kind::Process,
            source: format!("python3 -I {}", script.display()),
            auto_reload: true,
            ..Default::default()
        };
        for _ in 0..2 {
            let ext = start_with(&item, &shared, true, true).expect("v1 loads");
            crate::ext_host::with_host(&shared, |h| h.extensions.push(ext));
        }
        let mut watches = std::collections::HashMap::new();
        assert_eq!(reload_changed(&shared, &mut watches), 0, "first look");
        std::fs::write(&script, body("v2-new")).unwrap();
        assert_eq!(reload_changed(&shared, &mut watches), 0, "changed: settle");
        assert_eq!(reload_changed(&shared, &mut watches), 2, "both reloaded");
        crate::ext_host::with_host(&shared, |h| {
            assert_eq!(h.extensions.len(), 2);
            for e in &h.extensions {
                assert_eq!(e.hooks.extension_name(), "v2-new");
                assert_eq!(
                    e.launch,
                    crate::ext_host::Launch {
                        startup: true,
                        headless: true
                    }
                );
            }
        });
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// #1002 review: a process extension's non-protocol standard output is
    /// its output (kept and routed), and a failed registration carries what
    /// it wrote to standard error.
    #[test]
    fn process_output_is_routed_and_a_failed_start_keeps_its_traceback() {
        use webprobe_support::ext::{OutputRouting, OutputTo};
        if !program_available("python3") {
            use std::io::Write as _;
            let _ = writeln!(std::io::stderr(), "skipping: no python3");
            return;
        }
        let dir = std::env::temp_dir().join(format!("wp-ext-out-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (script, out) = (dir.join("ext.py"), dir.join("out.txt"));
        std::fs::write(
            &script,
            "import json,sys\nprint('hello from the extension',flush=True)\nprint(json.dumps({'type':'register','name':'p','hooks':[]}),flush=True)\nfor _ in sys.stdin: pass\n",
        )
        .unwrap();
        let shared = Arc::new(Shared::in_memory());
        let item = Installed {
            kind: Kind::Process,
            source: format!("python3 -I {}", script.display()),
            routing: OutputRouting {
                output: OutputTo::File,
                output_file: out.display().to_string(),
                ..Default::default()
            },
            ..Default::default()
        };
        let ext = start(&item, &shared, false).expect("loads");
        assert!(
            ext.hooks
                .errors()
                .contains(&"[out] hello from the extension".to_string())
        );
        assert_eq!(
            std::fs::read_to_string(&out).unwrap(),
            "hello from the extension\n"
        );
        drop(ext);
        let bad = dir.join("bad.py");
        std::fs::write(
            &bad,
            "import sys\nsys.stderr.write('Traceback: boom\\n');sys.stderr.flush()\nsys.exit(1)\n",
        )
        .unwrap();
        let item = Installed {
            kind: Kind::Process,
            source: format!("python3 -I {}", bad.display()),
            ..Default::default()
        };
        let e = start(&item, &shared, false)
            .err()
            .expect("fails")
            .to_string();
        assert!(e.contains(" | Traceback: boom"), "{e}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// #1002: "Save to file" appends each stream's lines to its file.
    #[test]
    fn routed_lines_are_saved_to_their_files() {
        use webprobe_support::ext::{OutputRouting, OutputTo, Stream};
        let dir = std::env::temp_dir().join(format!("wp-ext-route-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (out, err) = (dir.join("out.txt"), dir.join("err.txt"));
        let shared = Arc::new(Shared::in_memory());
        let routing = OutputRouting {
            output: OutputTo::File,
            output_file: out.display().to_string(),
            errors: OutputTo::File,
            errors_file: err.display().to_string(),
        };
        assert!(routing_tap(&shared, &OutputRouting::default()).is_none());
        let tap = routing_tap(&shared, &routing).unwrap();
        tap.sidecar_line("[out] hello");
        tap.sidecar_line("[error] oops");
        (tap.0)(Stream::Errors, "process stderr");
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "hello\n");
        assert_eq!(
            std::fs::read_to_string(&err).unwrap(),
            "oops\nprocess stderr\n"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// #1002 acceptance (with a process extension, which needs no JDK):
    /// with auto-reload on, replacing the extension's file reloads it in
    /// its place, and the new load's output is what it keeps.
    #[test]
    fn auto_reload_replaces_a_changed_extension() {
        if !program_available("python3") {
            eprintln!("skipping: no python3");
            return;
        }
        let dir = std::env::temp_dir().join(format!("wp-ext-reload-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("ext.py");
        let body = |name: &str| {
            format!(
                "import json,sys\nsys.stderr.write('loaded {name}\\n');sys.stderr.flush()\nprint(json.dumps({{'type':'register','name':'{name}','hooks':[]}}),flush=True)\nfor _ in sys.stdin: pass\n"
            )
        };
        std::fs::write(&script, body("v1")).unwrap();
        let shared = Arc::new(Shared::in_memory());
        let item = Installed {
            kind: Kind::Process,
            source: format!("python3 -I {}", script.display()),
            auto_reload: true,
            ..Default::default()
        };
        let ext = start(&item, &shared, false).expect("v1 loads");
        crate::ext_host::with_host(&shared, |h| h.extensions.push(ext));
        let mut watches = std::collections::HashMap::new();
        assert_eq!(reload_changed(&shared, &mut watches), 0, "first look");
        // A different size is a change even within the same mtime second.
        std::fs::write(&script, body("v2-new")).unwrap();
        assert_eq!(reload_changed(&shared, &mut watches), 0, "changed: settle");
        assert_eq!(
            reload_changed(&shared, &mut watches),
            1,
            "settled: reloaded"
        );
        let names = crate::ext_host::with_host(&shared, |h| {
            h.extensions
                .iter()
                .map(|e| e.hooks.extension_name().to_string())
                .collect::<Vec<_>>()
        });
        assert_eq!(names, ["v2-new"], "reloaded in its place");
        // The new process's stderr line arrives on its reader thread.
        let (_keep, tick) = std::sync::mpsc::channel::<()>();
        let mut lines = Vec::new();
        for _ in 0..100 {
            lines = crate::ext_host::with_host(&shared, |h| h.extensions[0].hooks.errors());
            if lines.iter().any(|l| l.contains("loaded v2-new")) {
                break;
            }
            let _ = tick.recv_timeout(Duration::from_millis(20));
        }
        assert!(
            lines.iter().any(|l| l.contains("loaded v2-new")),
            "{lines:?}"
        );
        crate::ext_host::with_host(&shared, |h| h.extensions.clear());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// F-25 slice b: a Wasm extension directory (extension.toml + module)
    /// with the manifest's SHA-256 matching the module.
    #[cfg(feature = "wasm-ext")]
    fn wasm_extension_dir(tag: &str, tamper: bool) -> std::path::PathBuf {
        use sha2::Digest as _;
        let dir = std::env::temp_dir().join(format!(
            "webprobe-core-wasmext-test-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let module: &[u8] = if tamper { b"tampered" } else { b"\0asm demo" };
        // The manifest always names the untampered hash, so `tamper`
        // produces a module whose bytes no longer match.
        let sha = sha2::Sha256::digest(b"\0asm demo")
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        std::fs::write(
            dir.join(webprobe_wasmext::MANIFEST_FILE),
            format!(
                "version = 1\nname = \"demo\"\nmodule = \"demo.wasm\"\nsha256 = \"{sha}\"\ngrants = [\"log\"]\n"
            ),
        )
        .unwrap();
        std::fs::write(dir.join("demo.wasm"), module).unwrap();
        dir
    }

    #[cfg(feature = "wasm-ext")]
    #[test]
    fn wasm_extension_with_an_unparseable_module_reports_the_error() {
        let dir = wasm_extension_dir("verified", false);
        let item = item(
            Kind::Wasm,
            dir.join(webprobe_wasmext::MANIFEST_FILE).to_str().unwrap(),
            true,
        );
        let shared = Shared::in_memory();
        let err = start_with(&item, &shared, true, true)
            .err()
            .expect("fails closed");
        assert!(
            matches!(&err, StartError::Wasm(reason) if reason.contains("does not parse")),
            "a verified module that does not parse is a load error: {err}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// F-25 slice c: a verified Wasm extension starts in the wasmtime host
    /// and its registered checks show on the UI surface (design §7.1).
    #[cfg(feature = "wasm-ext")]
    #[test]
    fn wasm_extension_starts_and_registers_its_checks() {
        use sha2::Digest as _;

        let dir = wasm_extension_dir("starts", false);
        let module = wat::parse_str(
            r#"
(module
  (import "webprobe.v1" "register_passive_check" (func $register (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 0) "Wasm sample: start wiring")
  (func (export "register")
    (drop (call $register (i32.const 0) (i32.const 24) (i32.const 1) (i32.const 2))))
  (func (export "check") (param i32)))
"#,
        )
        .unwrap();
        std::fs::write(dir.join("demo.wasm"), &module).unwrap();
        let sha = sha2::Sha256::digest(&module)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let manifest = std::fs::read_to_string(dir.join(webprobe_wasmext::MANIFEST_FILE)).unwrap();
        let manifest = manifest.replacen(
            &sha2::Sha256::digest(b"\0asm demo")
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
            &sha,
            1,
        );
        std::fs::write(dir.join(webprobe_wasmext::MANIFEST_FILE), manifest).unwrap();
        let item = item(
            Kind::Wasm,
            dir.join(webprobe_wasmext::MANIFEST_FILE).to_str().unwrap(),
            true,
        );
        let shared = Shared::in_memory();
        let loaded = start_with(&item, &shared, true, true).expect("a verified guest starts");
        let ui = loaded.hooks.ui().expect("a Wasm extension reports a UI");
        assert_eq!(ui.passive_checks, 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(feature = "wasm-ext")]
    #[test]
    fn wasm_extension_with_a_tampered_module_reports_the_mismatch() {
        let dir = wasm_extension_dir("tampered", true);
        let item = item(
            Kind::Wasm,
            dir.join(webprobe_wasmext::MANIFEST_FILE).to_str().unwrap(),
            true,
        );
        let shared = Shared::in_memory();
        let err = start_with(&item, &shared, true, true)
            .err()
            .expect("fails closed");
        assert!(
            matches!(err, StartError::Wasm(_)),
            "a tampered module is a verification error, not 'unavailable': {err}"
        );
        assert!(err.to_string().contains("sha256"), "{err}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(feature = "wasm-ext")]
    #[test]
    fn wasm_watched_files_cover_the_manifest_and_module() {
        let dir = wasm_extension_dir("watched", false);
        let item = item(
            Kind::Wasm,
            dir.join(webprobe_wasmext::MANIFEST_FILE).to_str().unwrap(),
            true,
        );
        let files = watched_files(&item);
        assert_eq!(files.len(), 2, "{files:?}");
        assert!(files[0].ends_with(webprobe_wasmext::MANIFEST_FILE));
        assert!(files[1].ends_with("demo.wasm"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A build without the `wasm-ext` feature verifies nothing and fails
    /// every Wasm extension closed.
    #[cfg(not(feature = "wasm-ext"))]
    #[test]
    fn without_the_feature_a_wasm_extension_fails_closed() {
        let item = item(Kind::Wasm, "/x/extension.toml", true);
        let shared = Shared::in_memory();
        let err = start_with(&item, &shared, true, true)
            .err()
            .expect("fails closed");
        assert!(matches!(err, StartError::WasmUnavailable), "{err}");
    }

    #[test]
    fn wasm_runtime_is_embedded_not_on_path() {
        let item = item(Kind::Wasm, "/x/extension.toml", true);
        assert_eq!(runtime_of(&item), None);
    }

    #[test]
    fn catalogue_wasm_entry_uses_its_manifest_path_as_is() {
        let entry = CatalogueEntry {
            name: "demo".into(),
            description: String::new(),
            kind: Kind::Wasm,
            command: "{dir}/demo/extension.toml".into(),
            requires: vec![],
        };
        let installed = entry.installed(std::path::Path::new("/cat dir"));
        assert_eq!(installed.kind, Kind::Wasm);
        assert_eq!(installed.source, "/cat dir/demo/extension.toml");
    }
}
