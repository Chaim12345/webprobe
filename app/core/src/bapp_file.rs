//! A BApp from a file on this machine (#2100): dropped on the Extensions page
//! or named in the Add dialog, `--extension` or `extension_load`.
//!
//! One that PortSwigger signed is the same as one from the store, and is
//! installed in its place. Any other is installed only when the user said so
//! after reading why; it has a folder of its own, never takes the place of a
//! BApp of the store, and is not updated.
//!
//! The file is not trusted: it is read once, up to a size, its files may not
//! leave the folder, and what is kept is a new zip of them.

use std::collections::BTreeMap;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::SystemTime;

use webprobe_support::ext::{Installed, Kind, OutputRouting};
use webprobe_support::sync::Mutex;

pub use crate::bapp_bundle::Signature;
use crate::bapp_bundle::{
    PORTSWIGGER, Signer, examine, load_in_place_of, manifest_value, unpacked_from,
};
use crate::bapp_store::{self, Bapp, BappKind, Install, StoreError};
use crate::ext_store::LiveHooks;
use crate::net::Shared;

/// The largest bundle that is read, as for a download from the store.
const MAX_BYTES: u64 = 256 << 20;
/// The most of a name or a description that is shown.
const MAX_LINE: usize = 200;
const MAX_TEXT: usize = 20_000;

/// Whether `path` names a BApp's bundle.
pub fn is_bundle(path: &str) -> bool {
    let extension = Path::new(path.trim()).extension();
    extension.is_some_and(|e| e.eq_ignore_ascii_case("bapp"))
}

/// Where bundles are kept that are not in the store's folders, each under the
/// SHA-256 of the file.
fn files_dir() -> PathBuf {
    crate::paths::Lookup::process()
        .data_dir()
        .join("bapp-files")
}

/// A bundle read from a file. What the user is asked about is what is
/// installed: the file is not read again.
pub struct BundleFile {
    pub bapp: Bapp,
    pub signature: Signature,
    bytes: Vec<u8>,
    clean: Vec<u8>,
    sha: String,
}

impl BundleFile {
    pub fn read(path: &Path) -> Result<BundleFile, StoreError> {
        Self::read_as(path, &PORTSWIGGER)
    }

    fn read_as(path: &Path, signer: &Signer) -> Result<BundleFile, StoreError> {
        let failed = |e: std::io::Error| format!("{}: {e}", path.display());
        let file = std::fs::File::open(path).map_err(failed)?;
        let mut bytes = Vec::new();
        file.take(MAX_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(failed)?;
        if bytes.len() as u64 > MAX_BYTES {
            return Err(format!("the bundle is larger than {} MB", MAX_BYTES >> 20).into());
        }
        let stem = path.file_stem().unwrap_or_default().to_string_lossy();
        let found = examine(&bytes, signer)?;
        let manifest = found.manifest.as_deref().unwrap_or_default();
        let bapp = bapp_of(manifest, &found.description_html, &stem);
        bapp.can_load()?;
        if found.signature == Signature::Good && !is_uuid(&bapp.uuid) {
            return Err("the bundle's manifest has no Uuid".into());
        }
        Ok(BundleFile {
            bapp,
            signature: found.signature,
            sha: bapp_store::sha256_hex(&bytes),
            clean: found.clean,
            bytes,
        })
    }

    /// What the user must know before it is installed; none: nothing to ask.
    pub fn questions(&self, shared: &Shared) -> Vec<String> {
        let list = bapp_store::load_cached().map(|(list, _)| list);
        let mut out = self.questions_with(shared, &list.unwrap_or_default());
        if self.bapp.kind == BappKind::Python && !bapp_store::jython_ready() {
            out.push(format!(
                "It is written in Python, and no Jython JAR is set: Jython {} is downloaded from Maven Central first.",
                bapp_store::JYTHON_VERSION
            ));
        }
        out
    }

    fn questions_with(&self, shared: &Shared, store: &[Bapp]) -> Vec<String> {
        let mut out = Vec::new();
        match self.signature {
            Signature::Good => {}
            Signature::Missing => out.push(
                "It has no signature: nothing shows that PortSwigger published it.".to_string(),
            ),
            Signature::Wrong => out.push(
                "It has a signature, but not PortSwigger's over these contents: it is damaged, was changed, or somebody else signed it.".to_string(),
            ),
        }
        let uuid = &self.bapp.uuid;
        if is_uuid(uuid) {
            if store.iter().any(|b| b.uuid == *uuid && b.revoked) {
                out.push("PortSwigger has withdrawn this BApp from the store.".to_string());
            }
            let installed = bapp_store::installed_serials(&bapp_store::sources(shared));
            match installed.get(uuid) {
                Some(_) if self.signature != Signature::Good => out.push(
                    "The store's version of it is installed. Both will run.".to_string(),
                ),
                Some(Some(serial)) if *serial > self.bapp.serial => out.push(format!(
                    "A newer version is installed (build {serial}, this is build {}). This one takes its place.",
                    self.bapp.serial
                )),
                _ => {}
            }
        }
        out
    }
}

fn is_uuid(uuid: &str) -> bool {
    uuid.len() == 32 && uuid.bytes().all(|b| b.is_ascii_hexdigit())
}

/// One line of a bundle's own text, to show: it may hold anything.
fn line(text: &str) -> String {
    let text = text
        .chars()
        .filter(|c| !c.is_control() && !is_direction(*c));
    text.take(MAX_LINE).collect()
}

/// The marks that turn the direction of the text after them.
fn is_direction(c: char) -> bool {
    matches!(c, '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// The BApp that a manifest names, `stem` being the file's own name.
fn bapp_of(manifest: &str, description_html: &str, stem: &str) -> Bapp {
    let get = |name| line(manifest_value(manifest, name).unwrap_or_default());
    let number = |name| get(name).parse::<u32>().unwrap_or(0);
    let name = Some(get("Name")).filter(|n| !n.trim().is_empty());
    Bapp {
        uuid: get("Uuid").to_ascii_lowercase(),
        name: name.unwrap_or_else(|| line(stem)),
        author: get("Author"),
        version: get("ScreenVersion"),
        serial: number("SerialVersion"),
        // Most bundles that are not of the store hold a JAR.
        kind: match manifest_value(manifest, "ExtensionType") {
            Some(_) => BappKind::from_code(number("ExtensionType")),
            None => BappKind::Java,
        },
        pro_only: get("ProOnly").eq_ignore_ascii_case("true"),
        rating: 0,
        popularity: 0,
        last_updated_ms: 0,
        revoked: false,
        description_html: description_html.to_string(),
        repo_url: String::new(),
    }
}

/// How the Add dialog is set for it.
#[derive(Clone, Default)]
pub struct Options {
    pub routing: OutputRouting,
    /// The user has read [`BundleFile::questions`] and wants it all the same.
    pub accepted: bool,
}

/// A BApp that was installed: its name, and its lines as they arrive.
pub type Loaded = (String, Option<LiveHooks>);

/// Install `file` in the background, start it and save the list.
pub fn install_in_background(
    shared: &Arc<Shared>,
    file: BundleFile,
    options: Options,
    done: impl FnOnce(Result<Loaded, StoreError>) + Send + 'static,
) {
    let shared = Arc::clone(shared);
    crate::util::spawn_contained("bapp_install", move || {
        let result = install(&shared, &file, options, &files_dir(), &bapp_store::online());
        shared.wake();
        done(result);
    });
}

fn install(
    shared: &Arc<Shared>,
    file: &BundleFile,
    options: Options,
    dir: &Path,
    with: &Install<'_>,
) -> Result<Loaded, StoreError> {
    let ours: Box<dyn Fn(&str) -> bool> = if file.signature == Signature::Good {
        let uuid = file.bapp.uuid.clone();
        Box::new(move |source| bapp_store::is_from(source, &uuid))
    } else {
        let folder = dir.join(&file.sha);
        Box::new(move |source| Path::new(source).starts_with(&folder))
    };
    let name = if file.signature == Signature::Good {
        let given = bapp_store::Given {
            bytes: &file.bytes,
            routing: options.routing,
        };
        bapp_store::install_given(shared, &file.bapp, Some(&given), with)?
    } else if options.accepted {
        install_unsigned(shared, file, options, dir, with)?
    } else {
        return Err("it is not signed by PortSwigger, and nobody was asked".into());
    };
    let live = crate::ext_host::with_host(shared, |h| {
        let from_here = |e: &&crate::ext_host::LoadedExtension| {
            e.source.as_ref().is_some_and(|s| ours(&s.source))
        };
        let ext = h.extensions.iter().rev().find(from_here);
        ext.map(|e| LiveHooks(Arc::downgrade(&e.hooks)))
    });
    forget(shared, |source| ours(source));
    Ok((name, live))
}

fn install_unsigned(
    shared: &Arc<Shared>,
    file: &BundleFile,
    options: Options,
    dir: &Path,
    with: &Install<'_>,
) -> Result<String, StoreError> {
    let name = &file.bapp.name;
    let folder = dir.join(&file.sha);
    let is_here = |s: &String| Path::new(s).starts_with(&folder);
    let Some(_busy) = bapp_store::Busy::claim(shared, &file.sha) else {
        return Err(format!("{name} is already being installed").into());
    };
    if bapp_store::sources(shared).iter().any(is_here) {
        return Err(format!("{name} is installed already, from the same file").into());
    }
    shared.log(&format!(
        "BApp file: installing {name}, which is not signed by PortSwigger, as the user asked"
    ));
    bapp_store::ready_for(shared, &file.bapp, with)?;
    let item = Installed {
        routing: options.routing,
        ..kept(shared, file, dir)?
    };
    match (with.start)(shared, item) {
        Ok(loaded) => {
            if let Err(e) = (with.save)(shared) {
                shared.log(&format!("Could not save the extension list: {e}"));
            }
            Ok(loaded)
        }
        Err(e) => {
            clean_up(shared, dir, &file.sha);
            Err(e)
        }
    }
}

/// Put `file` under its SHA-256 in `dir` and say what to load. A folder that is
/// complete is used as it is: another WebProbe may run from it.
fn kept(shared: &Shared, file: &BundleFile, dir: &Path) -> Result<Installed, StoreError> {
    let folder = dir.join(&file.sha);
    let complete = folder.join("complete");
    let source = std::fs::read_to_string(&complete).ok();
    if let Some(source) = source.filter(|s| Path::new(s).is_file()) {
        return Ok(Installed {
            kind: Kind::Java,
            source,
            ..Default::default()
        });
    }
    let item = bapp_store::keep(shared, &file.bapp, &file.bytes, &file.clean, &folder)?;
    std::fs::write(&complete, &item.source).map_err(|e| format!("{}: {e}", complete.display()))?;
    Ok(item)
}

/// Delete the folder of a bundle that no installed extension is loaded from.
fn clean_up(shared: &Shared, dir: &Path, sha: &str) {
    // A folder name here: only what `sha256_hex` writes.
    if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return;
    }
    let folder = dir.join(sha);
    let mut sources = bapp_store::sources(shared).into_iter();
    if !folder.exists() || sources.any(|s| Path::new(&s).starts_with(&folder)) {
        return;
    }
    shared.log(&match std::fs::remove_dir_all(&folder) {
        Ok(()) => format!("BApp file: deleted {}", folder.display()),
        Err(e) => format!("BApp file: could not delete {}: {e}", folder.display()),
    });
}

/// An extension with this source was removed from the list: delete its files
/// in the background when WebProbe made them.
pub fn removed_in_background(shared: &Arc<Shared>, source: &str) {
    bapp_store::removed_in_background(shared, source);
    let dir = files_dir();
    let inside = Path::new(source).strip_prefix(&dir).ok();
    let sha = inside.and_then(|p| p.iter().next()?.to_str());
    let Some(sha) = sha.map(str::to_string) else {
        return;
    };
    let shared = Arc::clone(shared);
    crate::util::spawn_contained("bapp_clean_up", move || clean_up(&shared, &dir, &sha));
}

/// Whether a run with nobody to ask may load a bundle that is not signed.
static UNSIGNED_ALLOWED: AtomicBool = AtomicBool::new(false);

/// Let `--extension` and `extension_load` load bundles that PortSwigger did not
/// sign (`--allow-unsigned-bapps`).
pub fn allow_unsigned(allowed: bool) {
    UNSIGNED_ALLOWED.store(allowed, Ordering::SeqCst);
}

/// Check each BApp file that a run was given and make the copy that is loaded
/// in its place. The error lists every file that cannot be loaded.
pub fn check_for_run(shared: &Shared, given: &[Installed]) -> Result<(), Vec<String>> {
    let is_ours = |i: &Installed| i.kind == Kind::Java && is_bundle(&i.source);
    if !given.iter().any(is_ours) {
        return Ok(());
    }
    let dir = run_dir().map_err(|e| vec![format!("a folder for BApp files: {e}")])?;
    let store = bapp_store::load_cached().map(|(list, _)| list);
    let allowed = UNSIGNED_ALLOWED.load(Ordering::SeqCst);
    check_for_run_in(shared, given, &store.unwrap_or_default(), &dir, allowed)
}

/// The folder for the copies of this process, which it holds until it ends.
fn run_dir() -> std::io::Result<PathBuf> {
    static HELD: Mutex<Option<RunFolder>> = Mutex::new(None);
    let mut held = HELD.lock();
    if held.is_none() {
        let runs = crate::paths::Lookup::process().data_dir().join("bapp-runs");
        *held = Some(RunFolder::new(&runs)?);
    }
    Ok(held.as_ref().map(|h| h.dir.clone()).unwrap_or_default())
}

/// A folder that no other process deletes while this is held. The system lets
/// go of the lock when the process ends, in whatever way.
struct RunFolder {
    dir: PathBuf,
    _lock: std::fs::File,
}

impl RunFolder {
    /// A new folder in `runs`, where those of runs that have ended are deleted.
    fn new(runs: &Path) -> std::io::Result<RunFolder> {
        std::fs::create_dir_all(runs)?;
        for entry in std::fs::read_dir(runs)?.flatten() {
            let path = entry.path();
            if path.extension().is_none_or(|e| e != "lock") {
                continue;
            }
            let Ok(lock) = std::fs::File::open(&path) else {
                continue;
            };
            if lock.try_lock().is_err() {
                continue;
            }
            // Held until the folder is gone: a run that starts waits for it.
            // What cannot be deleted is left for the next run.
            let dir = path.with_extension("");
            let gone = !dir.exists() || std::fs::remove_dir_all(&dir).is_ok();
            drop(lock);
            if gone {
                let _ = webprobe_support::files::remove(&path);
            }
        }
        let id = format!("{}-{:08x}", std::process::id(), rand::random::<u32>());
        let dir = runs.join(id);
        // Held before the folder is there: one without a lock is never deleted.
        let lock = std::fs::File::create_new(dir.with_extension("lock"))?;
        lock.lock()?;
        std::fs::create_dir(&dir)?;
        Ok(RunFolder { dir, _lock: lock })
    }
}

fn check_for_run_in(
    shared: &Shared,
    given: &[Installed],
    store: &[Bapp],
    dir: &Path,
    allowed: bool,
) -> Result<(), Vec<String>> {
    let mut failures = Vec::new();
    for item in given {
        let source = item.source.trim();
        if item.kind != Kind::Java || !is_bundle(source) {
            continue;
        }
        let copy = BundleFile::read(Path::new(source)).and_then(|file| {
            if file.signature != Signature::Good && !allowed {
                let why = file.questions_with(shared, &[]).remove(0);
                return Err(format!("{why} --allow-unsigned-bapps loads it all the same").into());
            }
            let is_withdrawn = |b: &Bapp| b.uuid == file.bapp.uuid && b.revoked;
            if store.iter().any(is_withdrawn) {
                shared.log(&format!(
                    "BApp file: PortSwigger has withdrawn {} from the store; it is loaded for this run",
                    file.bapp.name
                ));
            }
            kept(shared, &file, dir)
        });
        match copy {
            Ok(copy) => load_in_place_of(source, copy.source),
            Err(e) => failures.push(format!("{source}: {e}")),
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures)
    }
}

/// What an installed BApp says of itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct About {
    pub name: String,
    pub version: String,
    pub author: String,
    pub description: String,
    pub signature: Signature,
}

impl About {
    pub fn signature_text(&self) -> &'static str {
        match self.signature {
            Signature::Good => {
                "PortSwigger's. It is over the contents of the files, not over their names"
            }
            Signature::Missing => "None",
            Signature::Wrong => "Not PortSwigger's over these contents",
        }
    }
}

/// The bundle that an installed extension's source comes from: itself, or the
/// one its script was unpacked from.
fn bundle_of(source: &str) -> Option<PathBuf> {
    if is_bundle(source) {
        return Some(PathBuf::from(source.trim()));
    }
    unpacked_from(Path::new(source.trim()))
}

type Described = Option<Result<About, StoreError>>;

/// The file's time and size when it was read, and what was read.
type WasRead = (Option<SystemTime>, u64, Result<About, StoreError>);

static READ: Mutex<BTreeMap<PathBuf, WasRead>> = Mutex::new(BTreeMap::new());

/// Read what the BApp at `source` says of itself; `None` when it is no BApp.
/// A bundle that has not changed is not read again.
pub fn about(source: &str) -> Described {
    let bundle = bundle_of(source)?;
    let now = std::fs::metadata(&bundle).map(|m| (m.modified().ok(), m.len()));
    let (time, size) = now.unwrap_or_default();
    if let Some((then, before, about)) = READ.lock().get(&bundle)
        && (*then, *before) == (time, size)
    {
        return Some(about.clone());
    }
    let about = BundleFile::read(&bundle).map(|file| About {
        description: (file.bapp.description().chars())
            .filter(|c| (*c == '\n' || !c.is_control()) && !is_direction(*c))
            .take(MAX_TEXT)
            .collect(),
        signature: file.signature,
        name: file.bapp.name,
        version: file.bapp.version,
        author: file.bapp.author,
    });
    READ.lock().insert(bundle, (time, size, about.clone()));
    Some(about)
}

/// What is known of an installed extension's BApp so far.
#[derive(Clone, Debug)]
pub enum Seen {
    /// Read at the moment.
    Reading,
    NoBapp,
    Known(Arc<About>),
    Unreadable(String),
}

/// By session and source.
static SEEN: Mutex<BTreeMap<(usize, String), Seen>> = Mutex::new(BTreeMap::new());

fn session(shared: &Arc<Shared>) -> usize {
    Arc::as_ptr(shared) as usize
}

/// [`about`] for a view: read once in the background, a bundle may be large.
pub fn seen(shared: &Arc<Shared>, source: &str) -> Seen {
    let key = (session(shared), source.to_string());
    let mut all = SEEN.lock();
    if let Some(seen) = all.get(&key) {
        return seen.clone();
    }
    all.insert(key.clone(), Seen::Reading);
    drop(all);
    let shared = Arc::clone(shared);
    crate::util::spawn_contained("bapp_about", move || {
        let found = match about(&key.1) {
            None => Seen::NoBapp,
            Some(Ok(about)) => Seen::Known(Arc::new(about)),
            Some(Err(e)) => Seen::Unreadable(e.0),
        };
        SEEN.lock().insert(key, found);
        shared.wake();
    });
    Seen::Reading
}

/// Read the sources that `which` names again when they are next shown.
fn forget(shared: &Arc<Shared>, which: impl Fn(&str) -> bool) {
    let session = session(shared);
    SEEN.lock()
        .retain(|(s, source), _| *s != session || !which(source));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bapp_bundle::tests::{TEST_KEY, UUID, signed_bundle};
    use crate::bapp_bundle::zip_of;
    use crate::bapp_store::Source;

    /// A folder for one test, removed at its end.
    struct Folder(PathBuf);
    impl Folder {
        fn new() -> Folder {
            let name = format!("wp-bapp-file-{:08x}", rand::random::<u32>());
            let dir = std::env::temp_dir().join(name);
            std::fs::create_dir_all(&dir).unwrap();
            Folder(dir)
        }
        fn file(&self, name: &str, bytes: &[u8]) -> PathBuf {
            let path = self.0.join(name);
            std::fs::write(&path, bytes).unwrap();
            path
        }
        fn kept(&self) -> usize {
            std::fs::read_dir(self.0.join("bapp-files")).map_or(0, |d| d.count())
        }
    }
    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct Quiet;
    impl webprobe_support::ext::ProxyHooks for Quiet {
        fn extension_name(&self) -> &str {
            "Quiet"
        }
    }

    /// Stands in for the JVM: every extension starts, but for one whose file
    /// holds the word `broken`.
    fn start(shared: &Arc<Shared>, item: Installed) -> Result<String, StoreError> {
        let bytes = std::fs::read(&item.source).map_err(|e| e.to_string())?;
        if bytes.windows(6).any(|w| w == b"broken") {
            return Err("no entry class".into());
        }
        let mut ext = crate::ext_host::LoadedExtension::new(Quiet);
        ext.source = Some(item);
        crate::ext_host::with_host(shared, |h| h.extensions.push(ext));
        Ok("Quiet".into())
    }

    fn add(
        shared: &Arc<Shared>,
        folder: &Folder,
        file: &BundleFile,
        accepted: bool,
    ) -> Result<Loaded, StoreError> {
        let with = Install {
            store: Source {
                get: &|_, _, _| Err("nothing is downloaded".into()),
                check: &|bytes, b| crate::bapp_bundle::check(bytes, &b.uuid, b.serial, &TEST_KEY),
                dir: folder.0.join("bapps"),
            },
            jython: &|_| Ok(PathBuf::new()),
            start: &start,
            save: &|_| Ok(()),
        };
        let options = Options {
            accepted,
            ..Options::default()
        };
        install(shared, file, options, &folder.0.join("bapp-files"), &with)
    }

    const MINE: &[u8] = b"Name: My\x1b tool\nScreenVersion: 1.2\nAuthor: \xE2\x80\xAEMe\nExtensionType: 2\nEntryPoint: main.py\n";

    fn unsigned(code: &[u8]) -> Vec<u8> {
        zip_of(&[
            ("BappManifest.bmf", MINE, true),
            ("BappDescription.html", b"<p>Does <b>things</b>.</p>", false),
            ("main.py", code, true),
        ])
    }

    /// A signed file is installed as one of the store, without a question.
    #[test]
    fn a_signed_file_is_installed_like_one_of_the_store() {
        let folder = Folder::new();
        let shared = Shared::in_memory();
        let path = folder.file("Alpha.bapp", &signed_bundle());
        let file = BundleFile::read_as(&path, &TEST_KEY).unwrap();
        assert_eq!(file.signature, Signature::Good);
        assert_eq!(file.questions_with(&shared, &[]), Vec::<String>::new());
        let (name, live) = add(&shared, &folder, &file, false).unwrap();
        assert!(name == "Quiet" && live.is_some());
        let sources = bapp_store::sources(&shared);
        let place = folder.0.join("bapps").join(UUID).join("7");
        assert!(Path::new(&sources[0]).starts_with(&place), "{sources:?}");
        assert_eq!(folder.kept(), 0);
        // Again: in the place of the one there is.
        add(&shared, &folder, &file, false).unwrap();
        assert_eq!(bapp_store::sources(&shared).len(), 1);

        // Withdrawn, or older than what is installed: said first.
        let mut listed = file.bapp.clone();
        listed.revoked = true;
        let asked = file.questions_with(&shared, &[listed]);
        assert!(asked[0].contains("withdrawn"), "{asked:?}");
        let older = BundleFile {
            bapp: Bapp {
                serial: 6,
                ..file.bapp.clone()
            },
            ..BundleFile::read_as(&path, &TEST_KEY).unwrap()
        };
        let asked = older.questions_with(&shared, &[]);
        assert!(asked[0].contains("build 7, this is build 6"), "{asked:?}");
    }

    /// One that nobody signed is installed only when the user said so, in a
    /// folder of its own that goes with it.
    #[test]
    fn an_unsigned_file_is_not_installed_without_asking() {
        let folder = Folder::new();
        let shared = Shared::in_memory();
        let path = folder.file("x.bapp", &unsigned(b"class BurpExtender: pass\n"));
        let file = BundleFile::read(&path).unwrap();
        assert_eq!(file.signature, Signature::Missing);
        // What the file says is shown without what would garble the screen.
        assert_eq!((&*file.bapp.name, &*file.bapp.author), ("My tool", "Me"));
        assert!(file.questions_with(&shared, &[])[0].contains("no signature"));
        assert!(add(&shared, &folder, &file, false).is_err());
        assert!(folder.kept() == 0 && bapp_store::sources(&shared).is_empty());

        add(&shared, &folder, &file, true).unwrap();
        let source = bapp_store::sources(&shared).remove(0);
        assert!(source.ends_with("main.py") && bapp_store::uuid_of(&source).is_none());
        let about = about(&source).unwrap().unwrap();
        assert_eq!((&*about.name, &*about.version), ("My tool", "1.2"));
        assert_eq!(about.description, "Does things.");
        assert_eq!(about.signature, Signature::Missing);
        let twice = add(&shared, &folder, &file, true).unwrap_err();
        assert!(twice.0.contains("already"), "{twice}");
        // Kept while it is installed, deleted afterwards.
        let dir = folder.0.join("bapp-files");
        clean_up(&shared, &dir, &file.sha);
        assert_eq!(folder.kept(), 1);
        crate::ext_host::with_host(&shared, |h| h.extensions.clear());
        clean_up(&shared, &dir, "../bapps");
        clean_up(&shared, &dir, &file.sha);
        assert_eq!(folder.kept(), 0);

        // One that does not start leaves nothing.
        let broken = folder.file("y.bapp", &unsigned(b"broken"));
        let broken = BundleFile::read(&broken).unwrap();
        assert!(add(&shared, &folder, &broken, true).is_err());
        assert_eq!(folder.kept(), 0);
    }

    /// Another key's signature, and the store's BApp by name only: neither
    /// takes the place of the one that is installed.
    #[test]
    fn a_file_with_another_signature_does_not_pass_for_the_stores() {
        let folder = Folder::new();
        let shared = Shared::in_memory();
        let path = folder.file("Alpha.bapp", &signed_bundle());
        add(
            &shared,
            &folder,
            &BundleFile::read_as(&path, &TEST_KEY).unwrap(),
            false,
        )
        .unwrap();
        let file = BundleFile::read(&path).unwrap();
        assert_eq!(file.signature, Signature::Wrong);
        let asked = file.questions_with(&shared, &[]);
        assert!(asked[0].contains("not PortSwigger's") && asked[1].contains("Both will run"));
        assert!(add(&shared, &folder, &file, false).is_err());
        add(&shared, &folder, &file, true).unwrap();
        let sources = bapp_store::sources(&shared);
        assert_eq!(sources.len(), 2);
        assert!(sources[0].contains(UUID) && !sources[1].contains(UUID));
    }

    #[test]
    fn a_file_that_leaves_its_folder_or_is_no_bundle_is_refused() {
        let folder = Folder::new();
        for name in ["../a.py", "/a.py", "a/../../b.py", "C:\\a.py", "..\\a.py"] {
            let path = folder.file("x.bapp", &zip_of(&[(name, b"x", false)]));
            let err = BundleFile::read(&path).err().unwrap();
            assert!(err.0.contains("outside its folder"), "{name}: {err}");
        }
        let whole = unsigned(b"class BurpExtender: pass\n");
        for bytes in [&b""[..], b"no zip", &whole[..whole.len() - 1]] {
            assert!(BundleFile::read(&folder.file("x.bapp", bytes)).is_err());
        }
        assert!(BundleFile::read(&folder.0.join("absent.bapp")).is_err());
    }

    /// A run has nobody to ask: an unsigned file is refused without the
    /// option, whatever the folder it lies in is called. The extension keeps
    /// the path it was given, also when the file is another one later.
    #[test]
    fn a_run_loads_an_unsigned_file_only_with_the_option() {
        use crate::bapp_bundle::check_before_start;
        let folder = Folder::new();
        let shared = Shared::in_memory();
        let dir = folder.0.join("bapp-files");
        let sha = "a".repeat(64);
        let places = [
            "bapps/mine",
            "bapp-files",
            &format!("bapp-files/{sha}/../.."),
        ];
        std::fs::create_dir_all(dir.join(&sha)).unwrap();
        for place in places {
            let place = folder.0.join(place);
            std::fs::create_dir_all(&place).unwrap();
            let path = place.join("x.BAPP");
            std::fs::write(&path, unsigned(b"class BurpExtender: pass\n")).unwrap();
            let source = path.to_string_lossy().into_owned();
            let given = [Installed {
                kind: Kind::Java,
                source: source.clone(),
                ..Default::default()
            }];
            let refused = check_for_run_in(&shared, &given, &[], &dir, false).unwrap_err();
            assert!(refused.len() == 1 && refused[0].contains("--allow-unsigned-bapps"));
            assert_eq!(
                check_before_start(&source).unwrap(),
                source,
                "no copy was made"
            );
            check_for_run_in(&shared, &given, &[], &dir, true).unwrap();
            let copy = check_before_start(&source).unwrap();
            assert!(copy.ends_with("main.py"), "{copy}");
            // The second run uses what the first unpacked.
            check_for_run_in(&shared, &given, &[], &dir, true).unwrap();
            assert_eq!(check_before_start(&source).unwrap(), copy);
            std::fs::write(&path, unsigned(b"class BurpExtender: pass # 2\n")).unwrap();
            check_for_run_in(&shared, &given, &[], &dir, true).unwrap();
            assert_ne!(check_before_start(&source).unwrap(), copy);
        }
        // Not a bundle: nothing to check.
        let jar = [Installed {
            kind: Kind::Java,
            source: "/x/a.jar".into(),
            ..Default::default()
        }];
        check_for_run_in(&shared, &jar, &[], &dir, false).unwrap();
        assert_eq!(check_before_start("/x/a.jar").unwrap(), "/x/a.jar");
    }

    /// A run's folder stays while the run has it, and goes with a later run.
    #[test]
    fn a_runs_copies_are_deleted_by_a_later_run_and_not_while_in_use() {
        let folder = Folder::new();
        let runs = folder.0.join("bapp-runs");
        let first = RunFolder::new(&runs).unwrap();
        std::fs::write(first.dir.join("a.py"), "x").unwrap();
        let second = RunFolder::new(&runs).unwrap();
        assert!(first.dir.join("a.py").is_file() && second.dir.is_dir());
        let ended = first.dir.clone();
        drop(first);
        let third = RunFolder::new(&runs).unwrap();
        assert!(!ended.exists() && !ended.with_extension("lock").exists());
        assert!(second.dir.is_dir() && third.dir.is_dir());
    }

    /// A run has nobody to ask about a BApp that was withdrawn: it says so.
    #[test]
    fn a_withdrawn_bapp_is_named_in_the_log_of_a_run() {
        let folder = Folder::new();
        let shared = Shared::in_memory();
        let manifest = format!("Uuid: {UUID}\nName: Alpha\nExtensionType: 1\n");
        let path = folder.file(
            "x.bapp",
            &zip_of(&[("BappManifest.bmf", manifest.as_bytes(), false)]),
        );
        let given = [Installed {
            kind: Kind::Java,
            source: path.to_string_lossy().into_owned(),
            ..Default::default()
        }];
        let mut listed = BundleFile::read(&path).unwrap().bapp;
        let said = || shared.events.lock().iter().any(|e| e.contains("withdrawn"));
        let dir = folder.0.join("run");
        check_for_run_in(&shared, &given, &[listed.clone()], &dir, true).unwrap();
        assert!(!said());
        listed.revoked = true;
        check_for_run_in(&shared, &given, &[listed], &dir, true).unwrap();
        assert!(said());
    }

    /// Only a script that WebProbe unpacked is described by the bundle beside
    /// its folder.
    #[test]
    fn a_bundle_that_lies_near_an_extension_does_not_describe_it() {
        let folder = Folder::new();
        let sha = "a".repeat(64);
        let place = |of: &str| {
            let of = folder.0.join(of);
            std::fs::create_dir_all(of.join("files")).unwrap();
            std::fs::write(of.join("Other.bapp"), signed_bundle()).unwrap();
            of.join("files")
                .join("mine.py")
                .to_string_lossy()
                .into_owned()
        };
        let ours = [format!("bapps/{UUID}/7"), format!("bapp-files/{sha}")];
        for of in &ours {
            assert!(about(&place(of)).is_some(), "{of}");
        }
        let sha_up = format!("bapp-files/{sha}/files/../..");
        for of in ["home", "bapps/x/7", &format!("bapps/{UUID}/x"), &sha_up] {
            assert!(about(&place(of)).is_none(), "{of}");
        }
        assert!(about("/x/a.jar").is_none());
    }
}
