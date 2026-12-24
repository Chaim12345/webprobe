//! Java fetched on first use: a pinned Eclipse Temurin JDK for extensions,
//! Bambdas and script rules on a machine that has none. It is downloaded
//! only on a yes (the question asked when Java is first needed, the button
//! under Extensions settings, or `WEBPROBE_FETCH_JAVA=1`), checked against its pinned size and SHA-256, and
//! unpacked into `<data dir>/jdk/<version>/`. A configured or installed JDK
//! always wins over it ([`crate::paths::Lookup::java`]).

use std::ffi::OsStr;
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

pub use crate::jdk_pins::{PINS, Pin, pin, pin_for};
pub use crate::paths::JavaSource;
use crate::paths::{Lookup, Missing};

/// Set to `1` to let a feature that needs Java download it (headless runs
/// and tests; the desktop asks).
pub const FETCH_ENV: &str = "WEBPROBE_FETCH_JAVA";

/// Why the pinned JDK could not be installed.
#[derive(Debug)]
pub enum JdkError {
    /// No pinned build for this platform.
    Unsupported,
    /// A file or directory operation failed.
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    /// curl could not be run or reported a failure.
    Download { url: String, detail: String },
    /// The downloaded file is not the pinned size.
    Size { want: u64, got: u64 },
    /// The downloaded file is not the pinned content.
    Hash { want: String, got: String },
    /// tar could not be run or reported a failure.
    Unpack(String),
    /// The archive unpacked, but holds no java.
    NoJava,
}

impl fmt::Display for JdkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            JdkError::Unsupported => {
                f.write_str("WebProbe has no Java build pinned for this platform")
            }
            JdkError::Io { path, source } => write!(f, "{}: {source}", path.display()),
            JdkError::Download { url, detail } => {
                write!(f, "download of {url} failed: {detail}")
            }
            JdkError::Size { want, got } => write!(
                f,
                "the download is {got} bytes, not the pinned {want}; not used"
            ),
            JdkError::Hash { want, got } => write!(
                f,
                "the download's SHA-256 is {got}, not the pinned {want}; not used"
            ),
            JdkError::Unpack(detail) => write!(f, "could not unpack the Java archive: {detail}"),
            JdkError::NoJava => f.write_str("the Java archive holds no bin/java"),
        }
    }
}

impl std::error::Error for JdkError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            JdkError::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Why [`java_fetching`] has no java to give.
#[derive(Debug)]
pub enum JavaError {
    /// None found, and no leave to download one.
    Missing(Missing),
    /// None found, and the download failed.
    Download { missing: Missing, error: JdkError },
    /// None found yet: the user is being asked, or it is on its way.
    Asked,
}

impl fmt::Display for JavaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            JavaError::Missing(m) => m.fmt(f),
            JavaError::Download { missing, error } => {
                write!(f, "{missing} The Java download failed: {error}")
            }
            JavaError::Asked => f.write_str(
                "Java is needed for this and not here yet. WebProbe asks whether to download it; \
                 try again when it is there.",
            ),
        }
    }
}

impl std::error::Error for JavaError {}

impl From<Missing> for JavaError {
    fn from(m: Missing) -> Self {
        JavaError::Missing(m)
    }
}

/// Asks the user whether this build may be downloaded, and waits for the
/// answer.
pub type AskHook = Box<dyn Fn(&Pin) -> bool + Send + Sync>;

/// The question whether Java may be downloaded (#1753). It is asked once in a
/// run: what needs Java later goes by the same answer.
struct Question {
    hook: OnceLock<AskHook>,
    answer: Mutex<Option<bool>>,
    /// Work that does not wait has had it asked ([`java_or_ask`]).
    asked_aside: AtomicBool,
}

static QUESTION: Question = Question::new();

impl Question {
    const fn new() -> Self {
        Question {
            hook: OnceLock::new(),
            answer: Mutex::new(None),
            asked_aside: AtomicBool::new(false),
        }
    }

    /// The user's answer, asked for now when there is none yet. Others that
    /// need it meanwhile wait for the same one. No when nobody can be asked.
    fn may_fetch(&self) -> bool {
        let (Some(ask), Some(pin)) = (self.hook.get(), pin()) else {
            return false;
        };
        let mut answer = self.answer.lock().unwrap_or_else(|p| p.into_inner());
        *answer.get_or_insert_with(|| ask(pin))
    }

    /// The download failed: not again in this run, unless the user starts it
    /// (Extensions settings).
    fn give_up(&self) {
        *self.answer.lock().unwrap_or_else(|p| p.into_inner()) = Some(false);
    }

    /// Whether the answer may still be, or was, a yes. Does not wait.
    fn is_open(&self) -> bool {
        self.hook.get().is_some()
            && pin().is_some()
            && !matches!(self.answer.try_lock().as_deref(), Ok(Some(false)))
    }
}

/// How to ask the user: set once, by the desktop app at its start.
pub fn set_ask_hook(ask: AskHook) {
    let _ = QUESTION.hook.set(ask);
}

/// Whether [`java_fetching`] would now wait for the user: there is no Java,
/// and a window to ask in.
pub fn would_ask() -> bool {
    QUESTION.is_open() && !env_allows() && crate::paths::java().is_err()
}

static DOWNLOADING: AtomicBool = AtomicBool::new(false);

/// Whether the pinned JDK is being downloaded or unpacked now.
pub fn downloading() -> bool {
    DOWNLOADING.load(Ordering::Relaxed)
}

/// The java of the pinned JDK, when it has been downloaded and unpacked.
pub fn installed() -> Option<PathBuf> {
    Lookup::process().downloaded_java()
}

/// What [`in_use_recent`] last saw, and when.
type Seen = Option<(Instant, Option<(PathBuf, JavaSource)>)>;

static SEEN: Mutex<Seen> = Mutex::new(None);

/// The java in use and where it came from, looked up at most every two
/// seconds: for the settings row, which draws every frame.
pub fn in_use_recent() -> Option<(PathBuf, JavaSource)> {
    let mut seen = SEEN.lock().unwrap_or_else(|p| p.into_inner());
    if let Some((at, found)) = seen.as_ref()
        && at.elapsed() < Duration::from_secs(2)
    {
        return found.clone();
    }
    let found = Lookup::process().java_with_source().ok();
    *seen = Some((Instant::now(), found.clone()));
    found
}

/// The java of the pinned JDK, downloading and unpacking it first when it is
/// not there yet. About 200 MB: call it only when the user has said yes.
pub fn ensure() -> Result<PathBuf, JdkError> {
    static ONE: Mutex<()> = Mutex::new(());
    let _one = ONE.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(java) = installed() {
        return Ok(java);
    }
    let pin = pin().ok_or(JdkError::Unsupported)?;
    let root = Lookup::process().jdk_dir();
    std::fs::create_dir_all(&root).map_err(|e| io_error(&root, e))?;
    let part = root.join(unique_name(pin.version, "part"));
    tracing::info!("downloading Java {} from {}", pin.version, pin.url);
    DOWNLOADING.store(true, Ordering::Relaxed);
    let result = curl_fetch(pin, &part).and_then(|()| {
        verify_and_unpack(
            &part,
            pin.url.ends_with(".zip"),
            pin.size,
            pin.sha256,
            &root.join(pin.version),
        )
    });
    let _ = crate::files::remove(&part);
    DOWNLOADING.store(false, Ordering::Relaxed);
    if let Ok(java) = &result {
        tracing::info!("Java installed at {}", java.display());
        *SEEN.lock().unwrap_or_else(|p| p.into_inner()) = None;
    }
    result
}

/// [`crate::paths::java`], downloading the pinned JDK first when there is
/// none and `WEBPROBE_FETCH_JAVA=1` or the user allows it. For features about
/// to run Java code, on a thread that may wait minutes for the answer and the
/// download; a check that only asks whether Java is there uses
/// `paths::java`, which never touches the network.
pub fn java_fetching() -> Result<PathBuf, JavaError> {
    let may_fetch = || env_allows() || QUESTION.may_fetch();
    let fetch = || ensure().inspect_err(|_| QUESTION.give_up());
    java_fetching_with(&Lookup::process(), may_fetch, fetch)
}

/// [`java_fetching`] for work that must not wait for an answer: a message on
/// its way through the proxy, the end of a scan, a worker the window waits
/// for. Without Java it fails at once, and the question and the download go
/// on beside it.
pub fn java_or_ask() -> Result<PathBuf, JavaError> {
    let missing = match crate::paths::java() {
        Ok(java) => return Ok(java),
        Err(missing) => missing,
    };
    if env_allows() {
        return java_fetching();
    }
    if !QUESTION.is_open() {
        return Err(missing.into());
    }
    if !QUESTION.asked_aside.swap(true, Ordering::Relaxed) {
        crate::util::spawn_contained("jdk_ask", || {
            // Nobody else is there to say it.
            if let Err(JavaError::Download { error, .. }) = java_fetching() {
                crate::notice::toast(
                    crate::notice::Level::Error,
                    format!("Could not download Java: {error}"),
                );
            }
        });
    }
    Err(JavaError::Asked)
}

fn env_allows() -> bool {
    fetch_allowed(std::env::var_os(FETCH_ENV).as_deref())
}

fn fetch_allowed(value: Option<&OsStr>) -> bool {
    value.is_some_and(|v| v == "1")
}

fn java_fetching_with(
    lookup: &Lookup,
    may_fetch: impl FnOnce() -> bool,
    fetch: impl FnOnce() -> Result<PathBuf, JdkError>,
) -> Result<PathBuf, JavaError> {
    let missing = match lookup.java() {
        Ok(java) => return Ok(java),
        Err(missing) => missing,
    };
    if !may_fetch() {
        return Err(missing.into());
    }
    match fetch() {
        Ok(_) => Ok(lookup.java()?),
        Err(error) => Err(JavaError::Download { missing, error }),
    }
}

fn io_error(path: &Path, source: std::io::Error) -> JdkError {
    JdkError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// A file or directory name no other download (of this process or another)
/// is using.
fn unique_name(stem: &str, kind: &str) -> String {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{stem}.{}-{n}.{kind}", std::process::id())
}

fn curl_fetch(pin: &Pin, part: &Path) -> Result<(), JdkError> {
    let failed = |detail: String| JdkError::Download {
        url: pin.url.to_string(),
        detail,
    };
    let out = Command::new("curl")
        // --disable first: the user's ~/.curlrc (insecure, proxy) must not
        // apply to downloads that become code.
        .args([
            "--disable",
            "--silent",
            "--show-error",
            "--fail",
            "--location",
        ])
        .args(["--proto", "=https", "--max-time", "1800"])
        .args(["--max-filesize", &pin.size.to_string()])
        .arg("--output")
        .arg(part)
        .arg("--")
        .arg(pin.url)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| failed(format!("could not run curl: {e}")))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(failed(err.trim().trim_start_matches("curl: ").to_string()));
    }
    Ok(())
}

/// Refuse `archive` unless it has this size and SHA-256.
fn verify(archive: &Path, size: u64, sha256: &str) -> Result<(), JdkError> {
    use std::io::Read;
    let mut file = std::fs::File::open(archive).map_err(|e| io_error(archive, e))?;
    let got = file.metadata().map_err(|e| io_error(archive, e))?.len();
    if got != size {
        return Err(JdkError::Size { want: size, got });
    }
    let mut hash = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = file.read(&mut buf).map_err(|e| io_error(archive, e))?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
    }
    let got: String = hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
    if !got.eq_ignore_ascii_case(sha256) {
        return Err(JdkError::Hash {
            want: sha256.to_string(),
            got,
        });
    }
    Ok(())
}

/// The system tar. On Windows the one in System32 is bsdtar, which reads
/// zips; another tar earlier on PATH (GNU, from Git) does not.
fn tar_program() -> PathBuf {
    if cfg!(windows)
        && let Some(root) = std::env::var_os("SystemRoot")
    {
        return PathBuf::from(root).join("System32").join("tar.exe");
    }
    PathBuf::from("tar")
}

fn unpack(archive: &Path, zip: bool, into: &Path) -> Result<(), JdkError> {
    let out = Command::new(tar_program())
        .arg(if zip { "-xf" } else { "-xzf" })
        .arg(archive)
        .arg("-C")
        .arg(into)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| JdkError::Unpack(format!("could not run tar: {e}")))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(JdkError::Unpack(err.trim().to_string()));
    }
    Ok(())
}

/// Check `archive`, unpack it beside `dest` and rename that into place, so a
/// refused download or a failed unpack leaves nothing half-installed.
/// Returns the java under `dest`.
fn verify_and_unpack(
    archive: &Path,
    zip: bool,
    size: u64,
    sha256: &str,
    dest: &Path,
) -> Result<PathBuf, JdkError> {
    verify(archive, size, sha256)?;
    let name = dest.file_name().and_then(OsStr::to_str).unwrap_or("jdk");
    let staging = dest.with_file_name(unique_name(name, "unpack"));
    std::fs::create_dir_all(&staging).map_err(|e| io_error(&staging, e))?;
    let result = unpack(archive, zip, &staging).and_then(|()| {
        crate::paths::java_in(&staging).ok_or(JdkError::NoJava)?;
        // Another WebProbe may have installed it meanwhile.
        if let Some(java) = crate::paths::java_in(dest) {
            return Ok(java);
        }
        if dest.exists() {
            std::fs::remove_dir_all(dest).map_err(|e| io_error(dest, e))?;
        }
        if let Err(e) = crate::files::replace(&staging, dest) {
            return crate::paths::java_in(dest).ok_or_else(|| io_error(dest, e));
        }
        crate::paths::java_in(dest).ok_or(JdkError::NoJava)
    });
    // Gone already when it was renamed into place.
    let _ = std::fs::remove_dir_all(&staging);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SHA-256 of the three bytes "abc".
    const ABC_SHA256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("wp-jdk-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn java_name() -> String {
        format!("java{}", std::env::consts::EXE_SUFFIX)
    }

    fn put_java(bin: &Path) -> PathBuf {
        std::fs::create_dir_all(bin).unwrap();
        let java = bin.join(java_name());
        std::fs::write(&java, b"not really java").unwrap();
        java
    }

    #[test]
    fn every_platform_has_a_well_formed_pin() {
        for os in ["linux", "macos", "windows"] {
            for arch in ["x86_64", "aarch64"] {
                assert!(pin_for(os, arch).is_some(), "{os} {arch}");
            }
        }
        assert_eq!(PINS.len(), 6);
        for p in &PINS {
            assert!(
                p.url.starts_with("https://github.com/adoptium/"),
                "{}",
                p.url
            );
            assert_eq!(p.sha256.len(), 64, "{}", p.url);
            assert!(p.sha256.bytes().all(|b| b.is_ascii_hexdigit()));
            assert!(p.size > 0);
        }
    }

    #[test]
    fn an_unpacked_tree_is_found_in_both_layouts() {
        let Some(pin) = pin() else { return };
        for (tag, inner) in [("plain", "bin"), ("mac", "Contents/Home/bin")] {
            let data = scratch(&format!("layout-{tag}"));
            let lk = Lookup::with_vars([("WEBPROBE_DATA_DIR", data.clone())]);
            let java = put_java(&data.join("jdk").join(pin.version).join("jdk-x").join(inner));
            assert_eq!(lk.downloaded_java(), Some(java.clone()), "{tag}");
            assert_eq!(
                lk.java_with_source().unwrap(),
                (java, JavaSource::Downloaded)
            );
            let _ = std::fs::remove_dir_all(data);
        }
    }

    #[test]
    fn an_empty_or_half_written_tree_is_not_installed() {
        let Some(pin) = pin() else { return };
        let data = scratch("half");
        let lk = Lookup::with_vars([("WEBPROBE_DATA_DIR", data.clone())]);
        assert_eq!(lk.downloaded_java(), None);
        let jdk = data.join("jdk");
        std::fs::create_dir_all(jdk.join(pin.version).join("jdk-x/bin")).unwrap();
        // An unpack still in its staging directory does not count.
        put_java(
            &jdk.join(format!("{}.1-0.unpack", pin.version))
                .join("jdk-x/bin"),
        );
        assert_eq!(lk.downloaded_java(), None);
        assert!(lk.java().is_err());
        let _ = std::fs::remove_dir_all(data);
    }

    #[test]
    fn a_configured_jdk_wins_over_the_downloaded_one() {
        let Some(pin) = pin() else { return };
        let data = scratch("configured");
        put_java(&data.join("jdk").join(pin.version).join("jdk-x/bin"));
        let own = put_java(&data.join("own/bin"));
        let lk = Lookup::with_vars([
            ("WEBPROBE_DATA_DIR", data.clone()),
            ("WEBPROBE_JAVA", own.clone()),
        ]);
        assert_eq!(
            lk.java_with_source().unwrap(),
            (own, JavaSource::Configured)
        );
        let _ = std::fs::remove_dir_all(data);
    }

    #[test]
    fn nothing_is_fetched_without_the_switch() {
        assert!(fetch_allowed(Some(OsStr::new("1"))));
        assert!(!fetch_allowed(Some(OsStr::new("0"))));
        assert!(!fetch_allowed(None));
        let data = scratch("switch");
        let lk = Lookup::with_vars([("WEBPROBE_DATA_DIR", data.clone())]);
        let err = java_fetching_with(&lk, || false, || panic!("fetched without leave"));
        assert!(matches!(err, Err(JavaError::Missing(_))));
        let err = java_fetching_with(&lk, || true, || Err(JdkError::Unsupported));
        assert!(matches!(err, Err(JavaError::Download { .. })));
        let _ = std::fs::remove_dir_all(data);
    }

    #[test]
    fn the_user_is_asked_once_and_only_when_java_is_missing() {
        if pin().is_none() {
            return;
        }
        // Nobody to ask: no.
        assert!(!Question::new().may_fetch());
        assert!(!Question::new().is_open());
        for yes in [true, false] {
            let asked = std::sync::Arc::new(AtomicU64::new(0));
            let count = asked.clone();
            let q = Question::new();
            let hook: AskHook = Box::new(move |_| {
                count.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(30));
                yes
            });
            assert!(q.hook.set(hook).is_ok());
            assert!(q.is_open());
            // Several that need it at once share one question.
            std::thread::scope(|s| {
                let all: Vec<_> = (0..4).map(|_| s.spawn(|| q.may_fetch())).collect();
                for one in all {
                    assert_eq!(one.join().unwrap(), yes);
                }
            });
            assert_eq!(asked.load(Ordering::SeqCst), 1);
            assert_eq!(q.is_open(), yes);
            // A download that failed is not tried again by itself.
            q.give_up();
            assert!(!q.is_open() && !q.may_fetch());
        }
        let data = scratch("found");
        let own = put_java(&data.join("own/bin"));
        let lk = Lookup::with_vars([
            ("WEBPROBE_DATA_DIR", data.clone()),
            ("WEBPROBE_JAVA", own.clone()),
        ]);
        let java = java_fetching_with(&lk, || panic!("asked"), || panic!("fetched"));
        assert_eq!(java.unwrap(), own);
        let _ = std::fs::remove_dir_all(data);
    }

    /// The real thing, on this platform.
    #[test]
    #[ignore = "downloads about 200 MB; the jdk-pins workflow runs it"]
    fn the_pinned_build_downloads_and_runs() {
        let java = ensure().unwrap();
        for (tool, arg) in [("java", "-version"), ("javac", "--version")] {
            let tool = java.with_file_name(format!("{tool}{}", std::env::consts::EXE_SUFFIX));
            let out = Command::new(&tool).arg(arg).output().unwrap();
            assert!(out.status.success(), "{}: {out:?}", tool.display());
        }
        assert!(!downloading());
    }

    #[test]
    fn a_wrong_size_or_hash_is_refused_and_leaves_no_directory() {
        let dir = scratch("refused");
        let archive = dir.join("a.tar.gz");
        std::fs::write(&archive, b"abc").unwrap();
        let dest = dir.join("21");
        let err = verify_and_unpack(&archive, false, 4, ABC_SHA256, &dest);
        assert!(matches!(err, Err(JdkError::Size { want: 4, got: 3 })));
        let err = verify_and_unpack(&archive, false, 3, &"0".repeat(64), &dest);
        assert!(matches!(err, Err(JdkError::Hash { .. })));
        // Right size and hash, but not an archive: the unpack fails.
        let err = verify_and_unpack(&archive, false, 3, ABC_SHA256, &dest);
        assert!(matches!(err, Err(JdkError::Unpack(_))));
        let left: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .collect();
        assert_eq!(left, ["a.tar.gz"]);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_checked_archive_is_unpacked_into_place() {
        let dir = scratch("unpacked");
        put_java(&dir.join("src/jdk-x/bin"));
        let archive = dir.join("a.tar.gz");
        let made = Command::new("tar")
            .arg("-czf")
            .arg(&archive)
            .arg("-C")
            .arg(dir.join("src"))
            .arg("jdk-x")
            .status()
            .unwrap();
        assert!(made.success());
        let bytes = std::fs::read(&archive).unwrap();
        let hash: String = Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let dest = dir.join("21");
        let java = verify_and_unpack(&archive, false, bytes.len() as u64, &hash, &dest).unwrap();
        assert_eq!(java, dest.join("jdk-x/bin").join(java_name()));
        assert!(java.is_file());
        let _ = std::fs::remove_dir_all(dir);
    }
}
