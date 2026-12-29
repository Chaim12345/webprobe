//! Where external resources come from (R-02). One place decides, so a
//! release binary on another machine never looks in a developer's tree:
//!
//! 1. an explicit override (an environment variable naming the file or
//!    directory);
//! 2. a Burp `resources/` directory the user extracted from burpsuite.jar
//!    (`WEBPROBE_BURP_RESOURCES`), for PortSwigger's own files;
//! 3. documented defaults: `~/.config/webprobe/…`, WebProbe's data
//!    directory, and the usual Burp install locations.
//!
//! Each lookup returns either the path or a [`Missing`] that says what is
//! missing, where it was looked for and how to provide it; the feature that
//! needs it shows that message (toast, tab note, stderr). PortSwigger's
//! files (issue texts, wordlists, the RetireJS repository, the jar) are never
//! bundled. WebProbe's own files (the Montoya bridge source, the extension
//! catalogue and its examples) are embedded and written out when needed.

use std::fmt;
use std::path::{Path, PathBuf};

/// A resource that could not be found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Missing {
    /// What is missing, in a phrase.
    pub what: &'static str,
    /// Every place that was tried, in order.
    pub looked: Vec<PathBuf>,
    /// How to provide it.
    pub how: &'static str,
}

impl fmt::Display for Missing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let looked: Vec<String> = self
            .looked
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        write!(
            f,
            "{} not found (looked in: {}). {}",
            self.what,
            if looked.is_empty() {
                "nowhere".into()
            } else {
                looked.join(", ")
            },
            self.how
        )
    }
}

impl std::error::Error for Missing {}

/// Zip entry the embedded Montoya bridge sources need (added in Montoya
/// 2026.7; the request-engine API in `sidecar/Bridge.java`). A jar
/// without it cannot compile the bridge (#575).
const REQUIRED_API_ENTRY: &str = "burp/api/montoya/http/execution/RequestStatus.class";

/// Whether the zip/jar at `path` carries `entry`. Zip entry names appear
/// as plain bytes in the local file headers and again in the central
/// directory, so a streaming scan finds them without a zip dependency;
/// the tail of each chunk is carried over so a name straddling a chunk
/// boundary still matches.
fn jar_has_entry(path: &Path, entry: &str) -> bool {
    use std::io::Read;
    let Ok(mut f) = std::fs::File::open(path) else {
        return false;
    };
    let needle = entry.as_bytes();
    let mut buf = vec![0u8; 1 << 20];
    let mut tail: Vec<u8> = Vec::new();
    loop {
        let Ok(n) = f.read(&mut buf) else {
            return false;
        };
        if n == 0 {
            return false;
        }
        let mut window = std::mem::take(&mut tail);
        window.extend_from_slice(&buf[..n]);
        if window.windows(needle.len()).any(|w| w == needle) {
            return true;
        }
        let keep = needle.len().saturating_sub(1);
        let from = window.len().saturating_sub(keep);
        tail = window.split_off(from);
    }
}

/// Which candidate the Java lookup took.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JavaSource {
    /// `WEBPROBE_JAVA`.
    Configured,
    /// `$JAVA_HOME/bin`.
    JavaHome,
    /// `java` on `$PATH`.
    Path,
    /// The pinned JDK WebProbe downloaded (the jdk module).
    Downloaded,
}

impl JavaSource {
    /// How the settings row names it.
    pub fn label(self) -> &'static str {
        match self {
            JavaSource::Configured => "configured",
            JavaSource::JavaHome => "JAVA_HOME",
            JavaSource::Path => "PATH",
            JavaSource::Downloaded => "downloaded by WebProbe",
        }
    }
}

/// The launcher's file names in a `bin` directory.
const JAVA_NAMES: &[&str] = if cfg!(windows) {
    &["java", "java.exe"]
} else {
    &["java"]
};

/// The program `name` in `dir`. On Windows it is found without its `.exe`, as a
/// command line finds it.
pub fn program_in(dir: &Path, name: &str) -> Option<PathBuf> {
    program_with(dir, name, std::env::consts::EXE_SUFFIX)
}

fn program_with(dir: &Path, name: &str, suffix: &str) -> Option<PathBuf> {
    [dir.join(name), dir.join(format!("{name}{suffix}"))]
        .into_iter()
        .find(|p| p.is_file())
}

/// The java of a JDK unpacked in `dir`: `<top>/bin/java`, or on macOS
/// `<top>/Contents/Home/bin/java`, whatever the archive named `<top>`.
pub(crate) fn java_in(dir: &Path) -> Option<PathBuf> {
    let name = format!("java{}", std::env::consts::EXE_SUFFIX);
    let mut tops: Vec<PathBuf> = std::fs::read_dir(dir)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .collect();
    tops.sort();
    tops.iter()
        .flat_map(|top| {
            [
                top.join("Contents/Home/bin").join(&name),
                top.join("bin").join(&name),
            ]
        })
        .find(|p| p.is_file())
}

/// True for the `/usr/bin/java` every Mac has when no Java is installed in
/// `homes`: that program then only says so, and is no Java to use.
fn empty_java_stub(os: &str, java: &Path, homes: &[PathBuf]) -> bool {
    os == "macos"
        && java == Path::new("/usr/bin/java")
        && !homes.iter().any(|dir| java_in(dir).is_some())
}

/// Where a set of Burp resource files is read from: an extracted
/// directory (for scan configurations, the `BuiltInConfigs` directory; its
/// sibling `Preferences` holds Burp's defaults) or the burpsuite.jar itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BurpResources {
    Dir(PathBuf),
    Jar(PathBuf),
}

/// Where lookups read their settings from: the process environment, or a
/// fixed map in tests (so tests never touch the process-wide environment).
pub struct Lookup {
    vars: Option<std::collections::HashMap<String, std::ffi::OsString>>,
    /// Also try the fixed system locations (Burp install directories,
    /// /usr/bin/chromium, the directory of the running binary).
    system: bool,
}

/// The data directory of a process without a home. The temp directory is
/// shared on Unix, so one that another user made or can write to is not used.
fn temporary_data_dir() -> PathBuf {
    let temp = std::env::temp_dir();
    if cfg!(not(unix)) {
        return temp.join("webprobe");
    }
    static DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    DIR.get_or_init(|| {
        let usual = temp.join("webprobe-data");
        if crate::util::private_dir(&usual).is_ok() {
            return usual;
        }
        let own = temp.join(format!("webprobe-data-{}", crate::util::rnd_id(16)));
        if let Err(e) = crate::util::private_dir(&own) {
            tracing::error!("no data directory: {}: {e}", own.display());
        }
        own
    })
    .clone()
}

impl Lookup {
    /// The real environment and system locations.
    pub fn process() -> Lookup {
        Lookup {
            vars: None,
            system: true,
        }
    }

    /// Only these variables, no system locations.
    pub fn with_vars<'a>(vars: impl IntoIterator<Item = (&'a str, PathBuf)>) -> Lookup {
        Lookup {
            vars: Some(
                vars.into_iter()
                    .map(|(k, v)| (k.to_string(), v.into_os_string()))
                    .collect(),
            ),
            system: false,
        }
    }

    fn var(&self, name: &str) -> Option<PathBuf> {
        let v = match &self.vars {
            Some(m) => m.get(name).cloned(),
            None => std::env::var_os(name),
        };
        v.filter(|v| !v.is_empty()).map(PathBuf::from)
    }

    fn home(&self) -> Option<PathBuf> {
        self.var("HOME")
    }

    /// Where settings are kept: `$WEBPROBE_CONFIG_DIR`, else
    /// `$XDG_CONFIG_HOME/webprobe`, else `~/.config/webprobe`, else on Windows
    /// `%APPDATA%\\webprobe`.
    pub fn config_dir(&self) -> Option<PathBuf> {
        self.config_dir_on(cfg!(windows))
    }

    fn config_dir_on(&self, windows: bool) -> Option<PathBuf> {
        if let Some(own) = self.var("WEBPROBE_CONFIG_DIR") {
            return Some(own);
        }
        self.var("XDG_CONFIG_HOME")
            .or_else(|| self.home().map(|h| h.join(".config")))
            .or_else(|| self.var("APPDATA").filter(|_| windows))
            .map(|d| d.join("webprobe"))
    }

    /// Where WebProbe writes out its own embedded files: `$WEBPROBE_DATA_DIR`,
    /// else `$XDG_DATA_HOME/webprobe`, else `~/.local/share/webprobe`, else
    /// on Windows `%LOCALAPPDATA%\\webprobe\\data`, else a directory of this
    /// user's own in the temp directory: code that WebProbe runs is kept
    /// there.
    pub fn data_dir(&self) -> PathBuf {
        self.data_dir_on(cfg!(windows))
    }

    fn data_dir_on(&self, windows: bool) -> PathBuf {
        self.var("WEBPROBE_DATA_DIR")
            .or_else(|| self.var("XDG_DATA_HOME").map(|d| d.join("webprobe")))
            .or_else(|| self.home().map(|h| h.join(".local/share/webprobe")))
            .or_else(|| {
                let local = self.var("LOCALAPPDATA").filter(|_| windows);
                local.map(|d| d.join("webprobe").join("data"))
            })
            .unwrap_or_else(temporary_data_dir)
    }

    /// Where jars fetched from Maven Central are kept (the maven module).
    pub fn maven_dir(&self) -> PathBuf {
        self.data_dir().join("maven")
    }

    /// `$WEBPROBE_BURP_HOME`, then the usual Burp installation directories.
    fn burp_install_dirs(&self) -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = self.var("WEBPROBE_BURP_HOME").into_iter().collect();
        if self.system {
            v.extend(
                [
                    "/opt/BurpSuite",
                    "/opt/BurpSuitePro",
                    "/opt/BurpSuiteCommunity",
                ]
                .iter()
                .map(PathBuf::from),
            );
            if let Some(h) = self.home() {
                v.extend(
                    ["BurpSuitePro", "BurpSuiteCommunity", "BurpSuite"]
                        .iter()
                        .map(|d| h.join(d)),
                );
            }
        }
        v
    }

    /// The candidates for one PortSwigger resource: its own override `var`,
    /// `<WEBPROBE_BURP_RESOURCES>/<sub>`, `~/.config/webprobe/<sub>` and
    /// `<data dir>/<sub>`.
    fn burp_resource_candidates(&self, var: &str, sub: &str) -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = self.var(var).into_iter().collect();
        if let Some(r) = self.var("WEBPROBE_BURP_RESOURCES") {
            v.push(r.join(sub));
        }
        if let Some(c) = self.config_dir() {
            v.push(c.join(sub));
        }
        v.push(self.data_dir().join(sub));
        v
    }

    /// The user's own issue definitions (`KnowledgeBase/Issues/*.json`, in
    /// Burp's form), which replace WebProbe's in reports and advisories.
    pub fn knowledge_base(&self) -> Result<PathBuf, Missing> {
        let looked = self.burp_resource_candidates("WEBPROBE_KB_DIR", "KnowledgeBase/Issues");
        first_dir_with(&looked, |d| has_ext(d, "json")).ok_or(Missing {
            what: "Your own issue texts (KnowledgeBase/Issues/*.json)",
            looked,
            how: "WebProbe's own texts are used. Set WEBPROBE_KB_DIR to a directory of issue definitions, or WEBPROBE_BURP_RESOURCES to one that holds KnowledgeBase/Issues.",
        })
    }

    /// Burp's wordlists (`PayloadStrings/*.pay`), used by content discovery.
    pub fn payload_strings(&self) -> Result<PathBuf, Missing> {
        let looked = self.burp_resource_candidates("WEBPROBE_WORDLIST_DIR", "PayloadStrings");
        first_dir_with(&looked, |d| has_ext(d, "pay")).ok_or(Missing {
            what: "Burp's wordlists (PayloadStrings/*.pay)",
            looked,
            how: "Content discovery uses its small built-in lists. Extract resources/ from your burpsuite.jar and set WEBPROBE_BURP_RESOURCES, or set WEBPROBE_WORDLIST_DIR to a directory of .pay files.",
        })
    }

    /// Burp's JWT secret list (`Scanner/jwt_secrets.txt`) for "JWT weak
    /// HMAC secret": `$WEBPROBE_JWT_SECRETS`, then the resource directories.
    pub fn jwt_secrets(&self) -> Result<PathBuf, Missing> {
        let mut looked: Vec<PathBuf> = self.var("WEBPROBE_JWT_SECRETS").into_iter().collect();
        for dir in self.burp_resource_candidates("WEBPROBE_JWT_SECRETS_DIR", "Scanner") {
            looked.push(dir.join("jwt_secrets.txt"));
        }
        looked.iter().find(|p| p.is_file()).cloned().ok_or(Missing {
            what: "Burp's JWT secret list (Scanner/jwt_secrets.txt)",
            looked,
            how: "\"JWT weak HMAC secret\" tries only WebProbe's short built-in list. Extract resources/ from your burpsuite.jar and set WEBPROBE_BURP_RESOURCES, or set WEBPROBE_JWT_SECRETS to the file.",
        })
    }

    /// Burp's built-in scan configurations (R-11): a `BuiltInConfigs`
    /// directory (`$WEBPROBE_SCAN_CONFIGS_DIR`, then the resource
    /// directories), else read straight from the user's burpsuite.jar
    /// (`$WEBPROBE_BURP_JAR`, then the Burp install directories). The files
    /// are PortSwigger's and are never copied into WebProbe.
    pub fn burp_scan_configs(&self) -> Result<BurpResources, Missing> {
        let dirs = self.burp_resource_candidates("WEBPROBE_SCAN_CONFIGS_DIR", "BuiltInConfigs");
        if let Some(d) = first_dir_with(&dirs, |d| has_ext(d, "json")) {
            return Ok(BurpResources::Dir(d));
        }
        let mut looked = dirs;
        let jars = self.burp_jar_candidates();
        if let Some(j) = jars.iter().find(|p| p.is_file()) {
            return Ok(BurpResources::Jar(j.clone()));
        }
        looked.extend(jars);
        Err(Missing {
            what: "Burp's built-in scan configurations (BuiltInConfigs/*.json or burpsuite.jar)",
            looked,
            how: "Only WebProbe's own library entries are listed. Set WEBPROBE_BURP_JAR to your burpsuite.jar, or extract resources/ from it and set WEBPROBE_BURP_RESOURCES.",
        })
    }

    /// Where a burpsuite.jar may be: `$WEBPROBE_BURP_JAR` (unless it names
    /// the Montoya API jar), then the Burp install directories.
    fn burp_jar_candidates(&self) -> Vec<PathBuf> {
        let mut jars: Vec<PathBuf> = self
            .var("WEBPROBE_BURP_JAR")
            .into_iter()
            .filter(|p| !p.to_string_lossy().contains("montoya-api"))
            .collect();
        for d in self.burp_install_dirs() {
            jars.push(d.join("burpsuite.jar"));
            jars.push(d.join("burpsuite_pro.jar"));
            jars.push(d.join("burpsuite_community.jar"));
        }
        jars
    }

    /// The burpsuite.jar to read resources from, when there is one.
    pub fn burp_jar(&self) -> Option<PathBuf> {
        self.burp_jar_candidates().into_iter().find(|p| p.is_file())
    }

    /// A retire.js vulnerability repository: `$WEBPROBE_RETIREJS`, then
    /// Burp's `RetireJS/retirejs_repository.json` or retire.js's own
    /// `jsrepository.json` in the resource directories.
    pub fn retirejs_repository(&self) -> Result<PathBuf, Missing> {
        let mut looked: Vec<PathBuf> = self.var("WEBPROBE_RETIREJS").into_iter().collect();
        for dir in self.burp_resource_candidates("WEBPROBE_RETIREJS_DIR", "RetireJS") {
            looked.push(dir.join("retirejs_repository.json"));
            looked.push(dir.join("jsrepository.json"));
        }
        looked.iter().find(|p| p.is_file()).cloned().ok_or(Missing {
            what: "a retire.js repository (retirejs_repository.json or jsrepository.json)",
            looked,
            how: "\"Vulnerable JavaScript dependency\" is not checked. Download retire.js's repository (https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository-v4.json) to ~/.config/webprobe/RetireJS/jsrepository.json, or set WEBPROBE_RETIREJS to it, set WEBPROBE_BURP_JAR to your burpsuite.jar, or extract resources/ from it and set WEBPROBE_BURP_RESOURCES.",
        })
    }

    /// A jar with the Montoya API classes for the Java extension sidecar:
    /// `$WEBPROBE_BURP_JAR`, `~/.config/webprobe/montoya-api.jar`, the
    /// newest `net.portswigger.burp.extensions:montoya-api` in the local
    /// Maven repository (`~/.m2`), then a Burp installation. WebProbe does
    /// not ship the API: its POM names the Burp Suite Professional Licence
    /// Agreement, not an open licence.
    ///
    /// The two explicit sources (environment variable, config jar) win as
    /// before. Among the discovered ones (`~/.m2`, Burp installs), the
    /// first jar that carries [`REQUIRED_API_ENTRY`] wins, so a stale
    /// `.m2` jar cannot shadow a newer bundled Burp jar whose API the
    /// embedded bridge sources compile against (#575). When no discovered
    /// jar carries it, the first existing candidate is used as before and
    /// the bridge compile error names the gap.
    pub fn montoya_jar(&self) -> Result<PathBuf, Missing> {
        let mut looked: Vec<PathBuf> = self.var("WEBPROBE_BURP_JAR").into_iter().collect();
        if let Some(c) = self.config_dir() {
            looked.push(c.join("montoya-api.jar"));
        }
        let explicit = looked.len();
        // The pinned API WebProbe downloads on first use (the maven module),
        // newest version first.
        let mut fetched: Vec<PathBuf> = std::fs::read_dir(self.maven_dir())
            .map(|rd| {
                rd.flatten()
                    .map(|e| e.path())
                    .filter(|p| {
                        // Not its sources or its documentation, which a user
                        // can download too.
                        p.file_name()
                            .and_then(|n| n.to_str())
                            .and_then(|n| n.strip_prefix("montoya-api-")?.strip_suffix(".jar"))
                            .is_some_and(|v| v.bytes().all(|b| b == b'.' || b.is_ascii_digit()))
                    })
                    .collect()
            })
            .unwrap_or_default();
        fetched.sort_by_key(|p| {
            std::cmp::Reverse(
                p.file_stem()
                    .and_then(|s| s.to_str())
                    .and_then(|s| s.strip_prefix("montoya-api-"))
                    .map(|v| {
                        v.split('.')
                            .map(|x| x.parse::<u64>().unwrap_or(0))
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default(),
            )
        });
        looked.extend(fetched);
        if let Some(h) = self.home() {
            let repo = h.join(".m2/repository/net/portswigger/burp/extensions/montoya-api");
            let mut versions: Vec<PathBuf> = std::fs::read_dir(&repo)
                .map(|rd| {
                    rd.flatten()
                        .map(|e| e.path())
                        .filter(|p| p.is_dir())
                        .collect()
                })
                .unwrap_or_default();
            // Newest first ("2026.4" after "2025.12": compare numerically).
            let key = |p: &PathBuf| {
                p.file_name()
                    .map(|n| {
                        n.to_string_lossy()
                            .split('.')
                            .map(|x| x.parse::<u64>().unwrap_or(0))
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default()
            };
            versions.sort_by_key(|p| std::cmp::Reverse(key(p)));
            for v in versions {
                let name = v
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                looked.push(v.join(format!("montoya-api-{name}.jar")));
            }
        }
        // A Burp install is not searched: the API comes from Maven Central.
        let existing: Vec<&PathBuf> = looked.iter().filter(|p| p.is_file()).collect();
        // An explicit choice (env var or config jar) stands even when it
        // predates the required entry; only discovery is capability-aware.
        let chosen = looked[..explicit]
            .iter()
            .find(|p| p.is_file())
            .cloned()
            .or_else(|| {
                existing
                    .iter()
                    .find(|p| jar_has_entry(p, REQUIRED_API_ENTRY))
                    .map(|p| (*p).clone())
                    .or_else(|| existing.first().map(|p| (*p).clone()))
            });
        chosen.ok_or(Missing {
            what: "a jar with the Montoya API (montoya-api.jar)",
            looked,
            how: "Java (Montoya) extensions cannot load. WebProbe downloads the API from Maven Central when an extension first loads; if that failed, set WEBPROBE_BURP_JAR to montoya-api.jar (net.portswigger.burp.extensions:montoya-api).",
        })
    }

    /// Directories holding Burp's bundled Chromium (`burpbrowser/<version>/chrome`),
    /// `$WEBPROBE_BURP_BROWSER` first. Optional: the system browser is used
    /// when none exists, so this is a list, not an error.
    pub fn burp_browser_roots(&self) -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = self.var("WEBPROBE_BURP_BROWSER").into_iter().collect();
        v.extend(
            self.burp_install_dirs()
                .into_iter()
                .map(|d| d.join("burpbrowser")),
        );
        if self.system {
            v.push(PathBuf::from("/usr/lib/burpbrowser"));
        }
        v
    }

    /// Where the installers of Chrome, Chromium and Edge put them on `os`
    /// (`std::env::consts::OS`), for systems whose `PATH` does not name them.
    fn installed_browsers(&self, os: &str) -> Vec<PathBuf> {
        let (roots, names): (Vec<PathBuf>, &[&str]) = match os {
            "windows" => (
                ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"]
                    .iter()
                    .filter_map(|name| self.var(name))
                    .collect(),
                &[
                    "Google/Chrome/Application/chrome.exe",
                    "Chromium/Application/chrome.exe",
                    "Microsoft/Edge/Application/msedge.exe",
                ],
            ),
            "macos" => (
                std::iter::once(PathBuf::from("/Applications"))
                    .chain(self.home().map(|h| h.join("Applications")))
                    .collect(),
                &[
                    "Google Chrome.app/Contents/MacOS/Google Chrome",
                    "Chromium.app/Contents/MacOS/Chromium",
                    "Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
                ],
            ),
            _ => return Vec::new(),
        };
        // Every place of one browser before the next browser.
        (names.iter())
            .flat_map(|name| roots.iter().map(move |root| root.join(name)))
            .collect()
    }

    /// Chromium/Chrome binaries for the crawler and headless pages:
    /// `$WEBPROBE_CHROMIUM`, the usual system locations, then Burp's bundled one.
    pub fn chromium_candidates(&self) -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = self.var("WEBPROBE_CHROMIUM").into_iter().collect();
        if self.system {
            v.extend(
                [
                    "/usr/bin/chromium",
                    "/usr/bin/google-chrome",
                    "/usr/bin/chromium-browser",
                ]
                .iter()
                .map(PathBuf::from),
            );
            v.extend(self.installed_browsers(std::env::consts::OS));
        }
        let chrome = format!("chrome{}", std::env::consts::EXE_SUFFIX);
        for root in self.burp_browser_roots() {
            if let Ok(rd) = std::fs::read_dir(&root) {
                v.extend(rd.flatten().map(|d| d.path().join(&chrome)));
            }
        }
        v
    }

    /// The first Chromium binary that exists.
    pub fn chromium(&self) -> Result<PathBuf, Missing> {
        let looked = self.chromium_candidates();
        looked.iter().find(|p| p.is_file()).cloned().ok_or(Missing {
            what: "a Chromium or Chrome binary",
            looked,
            how: "The browser crawl is skipped. Install Chromium, or set WEBPROBE_CHROMIUM to a Chrome/Chromium binary.",
        })
    }

    /// The Obscura headless browser for the browser crawl: `$WEBPROBE_OBSCURA`,
    /// `obscura` on `$PATH` or in `~/.local/bin`, then `~/.local/opt/obscura/`
    /// (docs/EVAL-OBSCURA.md).
    pub fn obscura(&self) -> Result<PathBuf, Missing> {
        let mut looked: Vec<PathBuf> = self.var("WEBPROBE_OBSCURA").into_iter().collect();
        if let Some(path) = self.var("PATH") {
            looked.extend(std::env::split_paths(&path).map(|d| d.join("obscura")));
        }
        if let Some(home) = self.home() {
            looked.push(home.join(".local/bin/obscura"));
            looked.push(home.join(".local/opt/obscura/obscura"));
        }
        looked.iter().find(|p| p.is_file()).cloned().ok_or(Missing {
            what: "the Obscura headless browser",
            looked,
            how: "The Obscura browser crawl is skipped. Install Obscura (docs/EVAL-OBSCURA.md), or set WEBPROBE_OBSCURA to its binary.",
        })
    }

    /// Where the downloaded JDK is kept (the jdk module).
    pub fn jdk_dir(&self) -> PathBuf {
        self.data_dir().join("jdk")
    }

    /// The java of the pinned JDK, when it has been downloaded and unpacked.
    pub fn downloaded_java(&self) -> Option<PathBuf> {
        let pin = crate::jdk_pins::pin()?;
        java_in(&self.jdk_dir().join(pin.version))
    }

    /// A `java` launcher (11+, it runs the bridge as a source file):
    /// `$WEBPROBE_JAVA`, then `$JAVA_HOME/bin/java`, then `java` on `$PATH`,
    /// then the pinned JDK when WebProbe has downloaded it. Never downloads.
    pub fn java(&self) -> Result<PathBuf, Missing> {
        self.java_with_source().map(|(java, _)| java)
    }

    /// [`Lookup::java`], saying which candidate it took.
    pub fn java_with_source(&self) -> Result<(PathBuf, JavaSource), Missing> {
        let mut candidates: Vec<(PathBuf, JavaSource)> = self
            .var("WEBPROBE_JAVA")
            .map(|p| (p, JavaSource::Configured))
            .into_iter()
            .collect();
        if let Some(home) = self.var("JAVA_HOME") {
            let bin = home.join("bin");
            candidates.extend(
                JAVA_NAMES
                    .iter()
                    .map(|n| (bin.join(n), JavaSource::JavaHome)),
            );
        }
        if let Some(path) = self.var("PATH") {
            for dir in std::env::split_paths(&path) {
                candidates.extend(JAVA_NAMES.iter().map(|n| (dir.join(n), JavaSource::Path)));
            }
        }
        // The places the stub looks in itself (`/usr/libexec/java_home -V`).
        let mut apple = vec![PathBuf::from("/Library/Java/JavaVirtualMachines")];
        apple.extend(
            self.var("HOME")
                .map(|home| home.join("Library/Java/JavaVirtualMachines")),
        );
        let runs = |p: &Path| p.is_file() && !empty_java_stub(std::env::consts::OS, p, &apple);
        if let Some(found) = candidates.iter().find(|(p, _)| runs(p)) {
            return Ok(found.clone());
        }
        if let Some(java) = self.downloaded_java() {
            return Ok((java, JavaSource::Downloaded));
        }
        let mut looked: Vec<PathBuf> = candidates.into_iter().map(|(p, _)| p).collect();
        looked.push(self.jdk_dir());
        Err(Missing {
            what: "a JDK, Java 17 or later (the Montoya API jar targets Java 17; the bridge is compiled with the JDK's compiler on first use)",
            looked,
            how: "Java (Montoya) extensions cannot load. Install a JDK, set WEBPROBE_JAVA (or JAVA_HOME) to it, or let WebProbe download one (Extensions > Extensions settings, or WEBPROBE_FETCH_JAVA=1).",
        })
    }

    /// The bridge source written out under the data directory (the JVM runs
    /// a source file, so it needs one on disk).
    pub fn montoya_bridge_source(&self) -> std::io::Result<PathBuf> {
        let dir = self.data_dir().join("sidecar");
        for (name, text) in MONTOYA_BRIDGE_SOURCES {
            write_out(&dir.join(name), text.as_bytes())?;
        }
        Ok(dir.join("MontoyaBridge.java"))
    }

    /// The bridge compiled once into a class directory keyed by the
    /// sources, the API jar and the JVM (`classes-<key>` beside the
    /// sources), so a sidecar starts without compiling ~200 KB of Java
    /// in the source launcher each time. Compiled with the same `java`
    /// (its in-JDK javac), in a private directory renamed into place;
    /// launches in this process wait for one compile instead of racing.
    pub fn montoya_bridge_classes(&self, java: &Path, api_jar: &Path) -> Result<PathBuf, String> {
        use std::hash::{Hash, Hasher};
        static COMPILING: crate::sync::Mutex<()> = crate::sync::Mutex::new(());
        let main = self
            .montoya_bridge_source()
            .map_err(|e| format!("could not write the Montoya bridge source: {e}"))?;
        let dir = main.parent().map(Path::to_path_buf).unwrap_or_default();
        let mut h = std::collections::hash_map::DefaultHasher::new();
        (
            MONTOYA_BRIDGE_SOURCES,
            java,
            api_jar,
            std::fs::metadata(java).and_then(|m| m.modified()).ok(),
        )
            .hash(&mut h);
        let out = dir.join(format!("classes-{:016x}", h.finish()));
        let _one = COMPILING.lock();
        if out.join("MontoyaBridge.class").is_file() {
            mark_used(&out);
            prune_bridge_classes(&dir, &out);
            return Ok(out);
        }
        // A key directory without the classes is not trusted: rebuilt.
        if out.exists() {
            let _ = std::fs::remove_dir_all(&out);
        }
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let tmp = dir.join(format!(
            "classes-tmp{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        let result = compile_bridge(java, api_jar, &tmp, &[]).map_err(|e| {
            let _ = std::fs::remove_dir_all(&tmp);
            format!("could not run the Java compiler: {e}")
        })?;
        if !result.status.success() {
            let _ = std::fs::remove_dir_all(&tmp);
            return Err(format!(
                "the Montoya bridge did not compile: {}",
                String::from_utf8_lossy(&result.stderr).trim()
            ));
        }
        // Only a complete directory is renamed into place, so a compile
        // killed half-way never leaves a `classes-<key>` that looks usable.
        // Another WebProbe may have put the same classes in place first.
        if crate::files::replace(&tmp, &out).is_err() {
            let _ = std::fs::remove_dir_all(&tmp);
            if !out.join("MontoyaBridge.class").is_file() {
                return Err("could not store the compiled Montoya bridge".into());
            }
        }
        mark_used(&out);
        prune_bridge_classes(&dir, &out);
        Ok(out)
    }

    /// The extension catalogue directory: `$WEBPROBE_EXTENSIONS_DIR`, an
    /// `extensions/` directory next to the binary (a release archive), else
    /// the embedded catalogue written out under the data directory.
    pub fn extensions_dir(&self) -> std::io::Result<PathBuf> {
        let mut cands: Vec<PathBuf> = self.var("WEBPROBE_EXTENSIONS_DIR").into_iter().collect();
        if self.system
            && let Ok(exe) = std::env::current_exe()
        {
            cands.extend(exe.parent().map(|d| d.join("extensions")));
        }
        if let Some(d) = cands
            .into_iter()
            .find(|d| d.join("catalogue.json").is_file())
        {
            return Ok(d);
        }
        let root = self.data_dir();
        let dir = root.join("extensions");
        write_out(&dir.join("catalogue.json"), CATALOGUE_JSON.as_bytes())?;
        write_out(
            &dir.join("examples/marker_reflection.py"),
            EXAMPLE_MARKER.as_bytes(),
        )?;
        write_out(
            &dir.join("examples/security_headers.py"),
            EXAMPLE_HEADERS.as_bytes(),
        )?;
        // The catalogue names the demo jar as {dir}/../sidecar/demo-ext/demo-ext.jar.
        write_out(&root.join("sidecar/demo-ext/demo-ext.jar"), DEMO_EXT_JAR)?;
        Ok(dir)
    }
}

/// [`Lookup::knowledge_base`] in the process environment.
pub fn knowledge_base() -> Result<PathBuf, Missing> {
    Lookup::process().knowledge_base()
}

/// [`Lookup::payload_strings`] in the process environment.
pub fn payload_strings() -> Result<PathBuf, Missing> {
    Lookup::process().payload_strings()
}

/// The display names of the *.pay lists in `dir`: the file stems (burp.Zckm
/// strips a trailing ".pay"), sorted.
pub fn payload_list_names(dir: &Path) -> Vec<String> {
    let mut out: Vec<String> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|x| x == "pay"))
                .filter_map(|p| p.file_stem().map(|s| s.to_string_lossy().into_owned()))
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out
}

/// One `*.pay` list's entries: one per line, CRs stripped, blank lines
/// dropped. `name` is a display name from [`payload_list_names`].
pub fn payload_list(dir: &Path, name: &str) -> Result<Vec<String>, String> {
    if name.is_empty() || name.contains(['/', '\\']) {
        return Err(format!("not a payload list name: {name:?}"));
    }
    let text = std::fs::read_to_string(dir.join(format!("{name}.pay")))
        .map_err(|e| format!("could not read {name}.pay: {e}"))?;
    Ok(text
        .lines()
        .map(|l| l.trim_end_matches('\r'))
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect())
}

/// [`Lookup::burp_jar`] in the process environment.
pub fn burp_jar() -> Option<PathBuf> {
    Lookup::process().burp_jar()
}

/// [`Lookup::retirejs_repository`] in the process environment.
pub fn retirejs_repository() -> Result<PathBuf, Missing> {
    Lookup::process().retirejs_repository()
}

/// [`Lookup::montoya_jar`] in the process environment.
pub fn montoya_jar() -> Result<PathBuf, Missing> {
    Lookup::process().montoya_jar()
}

/// [`Lookup::burp_browser_roots`] in the process environment.
pub fn burp_browser_roots() -> Vec<PathBuf> {
    Lookup::process().burp_browser_roots()
}

/// The browsers installed in this system's usual folder for programs
/// (Windows and macOS).
pub fn installed_browsers() -> Vec<PathBuf> {
    let mut found = Lookup::process().installed_browsers(std::env::consts::OS);
    found.retain(|p| p.is_file());
    found
}

/// [`Lookup::chromium`] in the process environment.
pub fn chromium() -> Result<PathBuf, Missing> {
    Lookup::process().chromium()
}

/// [`Lookup::obscura`] in the process environment.
pub fn obscura() -> Result<PathBuf, Missing> {
    Lookup::process().obscura()
}

/// [`Lookup::java`] in the process environment.
pub fn java() -> Result<PathBuf, Missing> {
    Lookup::process().java()
}

/// [`Lookup::config_dir`] in the process environment.
pub fn config_dir() -> Option<PathBuf> {
    Lookup::process().config_dir()
}

/// [`Lookup::montoya_bridge_source`] in the process environment.
pub fn montoya_bridge_source() -> std::io::Result<PathBuf> {
    Lookup::process().montoya_bridge_source()
}

/// A bridge build's "last-used" stamp, rewritten at every sidecar launch.
const USED_STAMP: &str = "last-used";
/// A build no launch has used for this long is pruned.
const BRIDGE_CLASSES_TTL: std::time::Duration = std::time::Duration::from_secs(7 * 86_400);

fn mark_used(classes: &Path) {
    let _ = std::fs::write(
        classes.join(USED_STAMP),
        crate::util::now_secs().to_string(),
    );
}

/// Compile the embedded bridge sources into `tmp`, from a private copy
/// written under `tmp/src` and removed afterwards. Not from the shared
/// sources beside the class directories: another WebProbe (another build,
/// a test run in another checkout) rewrites those at every launch, and a
/// compile that read them half-way could store another build's classes
/// under this build's key.
fn compile_bridge(
    java: &Path,
    api_jar: &Path,
    tmp: &Path,
    options: &[&str],
) -> std::io::Result<std::process::Output> {
    let src = tmp.join("src");
    let written = MONTOYA_BRIDGE_SOURCES
        .iter()
        .try_for_each(|(name, text)| write_out(&src.join(name), text.as_bytes()));
    let result = written.and_then(|()| {
        crate::program::command(java)
            .args([
                "-m",
                "jdk.compiler/com.sun.tools.javac.Main",
                "-nowarn",
                "-proc:none",
                "-encoding",
                "UTF-8",
            ])
            .args(options)
            .arg("-cp")
            .arg(api_jar)
            .arg("-d")
            .arg(tmp)
            .args(
                MONTOYA_BRIDGE_SOURCES
                    .iter()
                    .map(|(name, _)| src.join(name)),
            )
            .output()
    });
    let _ = std::fs::remove_dir_all(&src);
    result
}

/// Drop bridge builds no WebProbe has launched for a week (another
/// WebProbe, older or newer, still running stamps its own build at every
/// sidecar launch, so a build in use is never pruned), and temporary
/// directories a killed compile left behind (older than an hour, so a
/// compile running in another process is kept).
fn prune_bridge_classes(dir: &Path, keep: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let now = std::time::SystemTime::now();
    let older = |p: &Path, age: std::time::Duration| {
        std::fs::metadata(p)
            .and_then(|m| m.modified())
            .is_ok_and(|t| now.duration_since(t).is_ok_and(|d| d > age))
    };
    for e in entries.flatten() {
        let path = e.path();
        let name = e.file_name().to_string_lossy().into_owned();
        if path == keep || !name.starts_with("classes-") {
            continue;
        }
        let stale = if name.starts_with("classes-tmp") {
            older(&path, std::time::Duration::from_secs(3600))
        } else {
            let stamp = path.join(USED_STAMP);
            older(
                if stamp.exists() { &stamp } else { &path },
                BRIDGE_CLASSES_TTL,
            )
        };
        if stale {
            let _ = std::fs::remove_dir_all(&path);
        }
    }
}

/// [`Lookup::jwt_secrets`] in the process environment.
pub fn jwt_secrets() -> Result<PathBuf, Missing> {
    Lookup::process().jwt_secrets()
}

/// [`Lookup::montoya_bridge_classes`] in the process environment.
pub fn montoya_bridge_classes(java: &Path, api_jar: &Path) -> Result<PathBuf, String> {
    Lookup::process().montoya_bridge_classes(java, api_jar)
}

/// [`Lookup::extensions_dir`] in the process environment.
pub fn extensions_dir() -> std::io::Result<PathBuf> {
    Lookup::process().extensions_dir()
}

fn has_ext(dir: &Path, ext: &str) -> bool {
    std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .any(|e| e.path().extension().is_some_and(|x| x == ext))
        })
        .unwrap_or(false)
}

fn first_dir_with(cands: &[PathBuf], ok: impl Fn(&Path) -> bool) -> Option<PathBuf> {
    cands.iter().find(|d| d.is_dir() && ok(d)).cloned()
}

// ---------------------------------------------------------------- embedded files

/// The Montoya bridge's source (WebProbe's own), compiled into the binary.
/// The Montoya bridge sources (one per API area; Java's multi-file source
/// launcher compiles them together from `MontoyaBridge.java`).
pub const MONTOYA_BRIDGE_SOURCES: [(&str, &str); 27] = [
    (
        "MontoyaBridge.java",
        include_str!("../../sidecar/MontoyaBridge.java"),
    ),
    ("Api.java", include_str!("../../sidecar/Api.java")),
    ("Wire.java", include_str!("../../sidecar/Wire.java")),
    ("Logs.java", include_str!("../../sidecar/Logs.java")),
    ("Legacy.java", include_str!("../../sidecar/Legacy.java")),
    (
        "LegacyCalls.java",
        include_str!("../../sidecar/LegacyCalls.java"),
    ),
    ("Python.java", include_str!("../../sidecar/Python.java")),
    ("Ruby.java", include_str!("../../sidecar/Ruby.java")),
    ("Messages.java", include_str!("../../sidecar/Messages.java")),
    ("BurpHttp.java", include_str!("../../sidecar/BurpHttp.java")),
    (
        "MimeSniff.java",
        include_str!("../../sidecar/MimeSniff.java"),
    ),
    ("Factory.java", include_str!("../../sidecar/Factory.java")),
    (
        "JsonNodes.java",
        include_str!("../../sidecar/JsonNodes.java"),
    ),
    ("Http2.java", include_str!("../../sidecar/Http2.java")),
    ("Settings.java", include_str!("../../sidecar/Settings.java")),
    ("Bridge.java", include_str!("../../sidecar/Bridge.java")),
    ("Ui.java", include_str!("../../sidecar/Ui.java")),
    ("Persist.java", include_str!("../../sidecar/Persist.java")),
    ("Utils.java", include_str!("../../sidecar/Utils.java")),
    ("Engine.java", include_str!("../../sidecar/Engine.java")),
    (
        "KeywordAnalysis.java",
        include_str!("../../sidecar/KeywordAnalysis.java"),
    ),
    (
        "VariationAnalysis.java",
        include_str!("../../sidecar/VariationAnalysis.java"),
    ),
    ("Ranking.java", include_str!("../../sidecar/Ranking.java")),
    ("Shell.java", include_str!("../../sidecar/Shell.java")),
    ("WsSocket.java", include_str!("../../sidecar/WsSocket.java")),
    (
        "EngineRun.java",
        include_str!("../../sidecar/EngineRun.java"),
    ),
    ("Bytes.java", include_str!("../../sidecar/Bytes.java")),
];
const DEMO_EXT_JAR: &[u8] = include_bytes!("../../sidecar/demo-ext/demo-ext.jar");
const CATALOGUE_JSON: &str = include_str!("../../extensions/catalogue.json");
const EXAMPLE_MARKER: &str = include_str!("../../extensions/examples/marker_reflection.py");
const EXAMPLE_HEADERS: &str = include_str!("../../extensions/examples/security_headers.py");

/// Write `bytes` to `path` unless it already holds them.
fn write_out(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if std::fs::read(path).ok().as_deref() == Some(bytes) {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    // Write beside and rename: a JVM starting at the same moment never
    // compiles a half-written file. The temporary name is unique per call,
    // so threads writing the same file at once (several sidecars starting
    // together) never rename each other's half-written temporary.
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = path.with_extension(format!("tmp{}-{n}", std::process::id()));
    std::fs::write(&tmp, bytes)?;
    crate::files::replace(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("wp-paths-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// #1801: `npx` is `npx.exe` on Windows.
    #[test]
    fn a_program_is_found_with_and_without_its_suffix() {
        let dir = scratch("program");
        std::fs::write(dir.join("tool.exe"), b"").unwrap();
        std::fs::create_dir(dir.join("folder")).unwrap();
        let exe = Some(dir.join("tool.exe"));
        assert_eq!(program_with(&dir, "tool", ".exe"), exe);
        assert_eq!(program_with(&dir, "tool.exe", ".exe"), exe);
        assert_eq!(program_with(&dir, "tool", ""), None);
        assert_eq!(program_with(&dir, "folder", ""), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn predefined_payload_lists_are_the_pay_stems() {
        let dir = scratch("paylists");
        std::fs::write(dir.join("Passwords.pay"), "a\nb\r\n\nc\n").unwrap();
        std::fs::write(dir.join("A-Z .pay"), "A\nB\n").unwrap();
        std::fs::write(dir.join("notes.txt"), "nope").unwrap();
        std::fs::write(dir.join("empty.pay"), "").unwrap();
        assert_eq!(
            payload_list_names(&dir),
            vec![
                "A-Z ".to_string(),
                "Passwords".to_string(),
                "empty".to_string()
            ]
        );
        assert_eq!(
            payload_list(&dir, "Passwords").unwrap(),
            vec!["a", "b", "c"]
        );
        assert_eq!(
            payload_list(&dir, "A-Z ").unwrap(),
            vec!["A", "B"],
            "the trailing space is part of the name"
        );
        assert!(payload_list(&dir, "../etc").is_err());
        assert!(payload_list(&dir, "missing").is_err());
        assert!(payload_list(&dir, "").is_err());
    }

    /// A run with a settings folder of its own leaves the user's alone.
    #[test]
    fn a_settings_folder_of_its_own_comes_first() {
        let vars = [
            ("WEBPROBE_CONFIG_DIR", "own"),
            ("XDG_CONFIG_HOME", "xdg"),
            ("HOME", "home"),
        ];
        let dir = |vars: &[(&'static str, &str)]| {
            Lookup::with_vars(vars.iter().map(|(k, v)| (*k, PathBuf::from(v)))).config_dir()
        };
        assert_eq!(dir(&vars), Some("own".into()));
        assert_eq!(dir(&vars[1..]), Some(PathBuf::from("xdg").join("webprobe")));
    }

    /// #1791: Windows sets neither `HOME` nor `XDG_CONFIG_HOME`.
    #[test]
    fn windows_has_folders_of_its_own() {
        let dir = |d: &str| PathBuf::from(d);
        let vars = [
            ("APPDATA", dir("roaming")),
            ("LOCALAPPDATA", dir("local")),
            ("ProgramFiles", dir("programs")),
        ];
        let lk = Lookup::with_vars(vars.clone());
        assert_eq!(
            lk.config_dir_on(true),
            Some(dir("roaming").join("webprobe"))
        );
        assert_eq!(
            lk.data_dir_on(true),
            dir("local").join("webprobe").join("data")
        );
        assert_eq!(lk.config_dir_on(false), None);
        assert_eq!(lk.data_dir_on(false), temporary_data_dir());
        // Settings saved under a home folder stay in use.
        let home = Lookup::with_vars(vars.into_iter().chain([("HOME", dir("home"))]));
        assert_eq!(home.config_dir_on(true), home.config_dir_on(false));

        let chrome = "Google/Chrome/Application/chrome.exe";
        let found = lk.installed_browsers("windows");
        assert_eq!(
            found[..2],
            [dir("programs").join(chrome), dir("local").join(chrome)]
        );
        assert!(found.last().unwrap().ends_with("msedge.exe"));
        assert_eq!(
            home.installed_browsers("macos")[0],
            dir("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
        );
        assert!(lk.installed_browsers("linux").is_empty());
    }

    /// Every resource resolves from an override directory, and with
    /// nothing anywhere the message names what, where and how.
    #[test]
    fn resources_resolve_from_overrides_and_say_what_is_missing() {
        let empty = scratch("empty");
        let res = scratch("res");
        let own = scratch("own");
        let base = || {
            vec![
                ("HOME", empty.clone()),
                ("WEBPROBE_DATA_DIR", empty.join("data")),
                ("WEBPROBE_BURP_RESOURCES", res.clone()),
            ]
        };
        let lk = Lookup::with_vars(base());
        // Nothing yet.
        let kb = lk.knowledge_base().unwrap_err();
        assert!(
            kb.looked.contains(&res.join("KnowledgeBase/Issues")),
            "{kb}"
        );
        assert!(
            kb.to_string().contains("not found (looked in: ")
                && kb.to_string().contains("WEBPROBE_BURP_RESOURCES"),
            "{kb}"
        );
        assert!(
            lk.payload_strings()
                .unwrap_err()
                .to_string()
                .contains("PayloadStrings")
        );
        assert!(
            lk.retirejs_repository()
                .unwrap_err()
                .to_string()
                .contains("WEBPROBE_RETIREJS")
        );
        assert!(
            lk.montoya_jar()
                .unwrap_err()
                .to_string()
                .contains("montoya-api")
        );
        assert!(
            lk.chromium()
                .unwrap_err()
                .to_string()
                .contains("WEBPROBE_CHROMIUM")
        );
        assert!(lk.java().unwrap_err().to_string().contains("WEBPROBE_JAVA"));
        // From the extracted resources directory.
        std::fs::create_dir_all(res.join("KnowledgeBase/Issues")).unwrap();
        std::fs::write(res.join("KnowledgeBase/Issues/0_x.json"), "{}").unwrap();
        std::fs::create_dir_all(res.join("PayloadStrings")).unwrap();
        std::fs::write(res.join("PayloadStrings/a.pay"), "x").unwrap();
        std::fs::create_dir_all(res.join("RetireJS")).unwrap();
        std::fs::write(res.join("RetireJS/retirejs_repository.json"), "{}").unwrap();
        assert_eq!(
            lk.knowledge_base().unwrap(),
            res.join("KnowledgeBase/Issues")
        );
        assert_eq!(lk.payload_strings().unwrap(), res.join("PayloadStrings"));
        assert_eq!(
            lk.retirejs_repository().unwrap(),
            res.join("RetireJS/retirejs_repository.json")
        );
        // Explicit overrides win.
        std::fs::write(own.join("jsrepository.json"), "{}").unwrap();
        std::fs::write(own.join("montoya-api.jar"), "PK").unwrap();
        std::fs::write(own.join("chrome"), "").unwrap();
        std::fs::create_dir_all(own.join("jdk/bin")).unwrap();
        std::fs::write(own.join("jdk/bin/java"), "").unwrap();
        let mut vars = base();
        vars.push(("JAVA_HOME", own.join("jdk")));
        vars.extend([
            ("WEBPROBE_RETIREJS", own.join("jsrepository.json")),
            ("WEBPROBE_BURP_JAR", own.join("montoya-api.jar")),
            ("WEBPROBE_CHROMIUM", own.join("chrome")),
        ]);
        let lk = Lookup::with_vars(vars);
        assert_eq!(
            lk.retirejs_repository().unwrap(),
            own.join("jsrepository.json")
        );
        assert_eq!(lk.montoya_jar().unwrap(), own.join("montoya-api.jar"));
        assert_eq!(lk.chromium().unwrap(), own.join("chrome"));
        assert_eq!(lk.java().unwrap(), own.join("jdk/bin/java"));
        // WebProbe's own files are written out on demand.
        let bridge = lk.montoya_bridge_source().unwrap();
        assert!(
            bridge.starts_with(empty.join("data"))
                && std::fs::read_to_string(&bridge)
                    .unwrap()
                    .contains("class MontoyaBridge")
        );
        let ext = lk.extensions_dir().unwrap();
        assert!(
            ext.join("catalogue.json").is_file()
                && ext.join("../sidecar/demo-ext/demo-ext.jar").is_file(),
            "{}",
            ext.display()
        );
    }

    /// #575: a stale discovered jar (`.m2` 2026.4, no `http.execution`)
    /// must not shadow a capable bundled Burp jar; with no capable jar
    /// anywhere, the first existing candidate is still used.
    #[test]
    fn montoya_jar_prefers_a_capable_discovered_jar() {
        let home = scratch("montoya-home");
        let burp = scratch("montoya-burp");
        let data = scratch("montoya-data");
        let stale = home.join(".m2/repository/net/portswigger/burp/extensions/montoya-api/2026.4");
        std::fs::create_dir_all(&stale).unwrap();
        let stale_jar = stale.join("montoya-api-2026.4.jar");
        std::fs::write(&stale_jar, b"PK no execution api here").unwrap();
        let mut capable = vec![b'P', b'K'];
        capable.extend_from_slice(b"pad");
        capable.extend_from_slice(REQUIRED_API_ENTRY.as_bytes());
        // A Burp install is not searched, even with a capable jar in it.
        std::fs::write(burp.join("burpsuite.jar"), &capable).unwrap();
        let vars = || {
            [
                ("HOME", home.clone()),
                ("WEBPROBE_BURP_HOME", burp.clone()),
                ("WEBPROBE_DATA_DIR", data.clone()),
            ]
        };
        let lk = Lookup::with_vars(vars());
        assert_eq!(
            lk.montoya_jar().unwrap(),
            stale_jar,
            "no capable jar: the first existing candidate stands; Burp's is ignored"
        );
        // What WebProbe downloaded for the user to read is not the API.
        let maven = data.join("maven");
        std::fs::create_dir_all(&maven).unwrap();
        for kind in ["sources", "javadoc"] {
            std::fs::write(maven.join(format!("montoya-api-2026.7-{kind}.jar")), "x").unwrap();
        }
        assert_eq!(lk.montoya_jar().unwrap(), stale_jar);
        // The pinned jar WebProbe downloaded wins over a stale .m2 jar.
        let fetched = maven.join("montoya-api-2026.7.jar");
        std::fs::write(&fetched, &capable).unwrap();
        assert_eq!(lk.montoya_jar().unwrap(), fetched);
        // An explicit env choice stands even when it is the stale jar.
        let mut with_env = vars().to_vec();
        with_env.push(("WEBPROBE_BURP_JAR", stale_jar.clone()));
        let lk = Lookup::with_vars(with_env);
        assert_eq!(lk.montoya_jar().unwrap(), stale_jar);
    }

    #[test]
    fn jar_has_entry_matches_across_chunk_boundaries() {
        let dir = scratch("jar-entry");
        let needle = REQUIRED_API_ENTRY.as_bytes();
        // Entry name straddling the probe's 1 MiB read chunk.
        let mut bytes = vec![b'x'; (1 << 20) - 10];
        bytes.extend_from_slice(needle);
        bytes.extend_from_slice(b"tail");
        let hit = dir.join("hit.jar");
        std::fs::write(&hit, &bytes).unwrap();
        assert!(jar_has_entry(&hit, REQUIRED_API_ENTRY));
        let miss = dir.join("miss.jar");
        std::fs::write(&miss, b"no entry here").unwrap();
        assert!(!jar_has_entry(&miss, REQUIRED_API_ENTRY));
        assert!(!jar_has_entry(&dir.join("absent.jar"), REQUIRED_API_ENTRY));
    }

    /// The bridge is compiled once into `classes-<key>`; a partial
    /// directory is never used, and builds unused for a week are pruned.
    #[test]
    fn bridge_compiles_from_its_own_sources_not_the_shared_copy() {
        let (Ok(java), Ok(api)) = (super::java(), super::montoya_jar()) else {
            eprintln!("skipping: no JDK or Montoya API jar");
            return;
        };
        let data = std::env::temp_dir().join(format!("wp-bridge-private-{}", std::process::id()));
        // The shared copy as another build left it: not this build's code.
        let shared = data.join("sidecar");
        std::fs::create_dir_all(&shared).unwrap();
        std::fs::write(shared.join("Engine.java"), "class Engine { broken").unwrap();
        let tmp = data.join("classes-tmp-test");
        // For the oldest Java WebProbe accepts, whichever one is installed here.
        let compiled = compile_bridge(&java, &api, &tmp, &["--release", "17"]).unwrap();
        assert!(
            compiled.status.success(),
            "{}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        assert!(tmp.join("Engine.class").is_file() && tmp.join("MontoyaBridge.class").is_file());
        assert!(!tmp.join("src").exists(), "the private sources are removed");
        let _ = std::fs::remove_dir_all(&data);
    }

    #[test]
    fn bridge_classes_are_compiled_once_and_old_ones_pruned() {
        let (Ok(java), Ok(api)) = (super::java(), super::montoya_jar()) else {
            eprintln!("skipping: no JDK or Montoya API jar");
            return;
        };
        let data = std::env::temp_dir().join(format!("wp-bridge-classes-{}", std::process::id()));
        let lk = Lookup::with_vars(vec![("WEBPROBE_DATA_DIR", data.clone())]);
        let sidecar = data.join("sidecar");
        // A temp dir of a compile in progress, an older build another
        // WebProbe used yesterday, and one unused for eight days.
        let week_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(8 * 86_400);
        let day_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(86_400);
        for (name, used) in [
            ("classes-0000000000000001", day_ago),
            ("classes-0000000000000002", week_ago),
        ] {
            std::fs::create_dir_all(sidecar.join(name)).unwrap();
            let f = std::fs::File::create(sidecar.join(name).join(USED_STAMP)).unwrap();
            f.set_modified(used).unwrap();
        }
        std::fs::create_dir_all(sidecar.join("classes-tmp1-0")).unwrap();
        let out = lk.montoya_bridge_classes(&java, &api).unwrap();
        assert!(
            out.join("MontoyaBridge.class").is_file()
                && out.join("Engine.class").is_file()
                && out.join(USED_STAMP).is_file()
        );
        assert!(
            sidecar.join("classes-0000000000000001").exists(),
            "a build used recently may belong to a running WebProbe"
        );
        assert!(
            !sidecar.join("classes-0000000000000002").exists(),
            "a build unused for a week is pruned"
        );
        assert!(
            sidecar.join("classes-tmp1-0").exists(),
            "a recent temp dir may be another process compiling"
        );
        // Cached: the same directory, not compiled again.
        let stamp = std::fs::metadata(out.join("MontoyaBridge.class"))
            .unwrap()
            .modified()
            .unwrap();
        assert_eq!(lk.montoya_bridge_classes(&java, &api).unwrap(), out);
        assert_eq!(
            std::fs::metadata(out.join("MontoyaBridge.class"))
                .unwrap()
                .modified()
                .unwrap(),
            stamp
        );
        // A key directory without its classes (not ours to trust) is rebuilt.
        std::fs::remove_file(out.join("MontoyaBridge.class")).unwrap();
        let _ = std::fs::remove_dir_all(&out);
        std::fs::create_dir_all(&out).unwrap();
        assert!(
            lk.montoya_bridge_classes(&java, &api)
                .unwrap()
                .join("MontoyaBridge.class")
                .is_file()
        );
        let _ = std::fs::remove_dir_all(data);
    }

    /// Threads writing the same file at once (sidecars starting together)
    /// never leave a half-written file behind.
    #[test]
    fn concurrent_write_out_never_leaves_a_partial_file() {
        let dir = std::env::temp_dir().join(format!("wp-writeout-{}", std::process::id()));
        let path = dir.join("Big.java");
        let texts: Vec<Vec<u8>> = (0..8u8).map(|k| vec![b'a' + k; 400_000]).collect();
        std::thread::scope(|s| {
            for t in &texts {
                let path = &path;
                s.spawn(move || {
                    for _ in 0..5 {
                        write_out(path, t).unwrap();
                    }
                });
            }
        });
        let got = std::fs::read(&path).unwrap();
        assert!(
            texts.contains(&got),
            "a mixed or partial file of {} bytes",
            got.len()
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// No absolute developer path or build-tree lookup remains in the
    /// sources outside tests.
    #[test]
    fn no_developer_paths_outside_tests() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut sources = Vec::new();
        let mut stack = vec![root.join("core/src"), root.join("src")];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).unwrap().flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.extension().is_some_and(|x| x == "rs") && !p.ends_with("paths.rs") {
                    let text = std::fs::read_to_string(&p).unwrap();
                    sources.push((p, text));
                }
            }
        }
        // A file that another one declares as a test module is test code too.
        let mut test_files = std::collections::HashSet::new();
        for (p, text) in &sources {
            let lines: Vec<&str> = text.lines().map(str::trim).collect();
            for two in lines.windows(2).filter(|two| two[0] == "#[cfg(test)]") {
                let file = two[1].strip_prefix("#[path = \"");
                if let Some(file) = file.and_then(|f| f.strip_suffix("\"]")) {
                    test_files.insert(p.with_file_name(file));
                }
            }
        }
        assert!(!test_files.is_empty());
        let mut offenders = Vec::new();
        for (p, text) in &sources {
            if test_files.contains(p) {
                continue;
            }
            // Everything from the first test module on is test code.
            let code = text.split("#[cfg(test)]").next().unwrap_or("");
            for (n, line) in code.lines().enumerate() {
                let l = line.trim_start();
                if l.starts_with("//") {
                    continue;
                }
                if l.contains("\"/root/")
                    || l.contains("/opt/BurpSuite")
                    || l.contains("CARGO_MANIFEST_DIR")
                    || l.contains("\"/tmp/")
                {
                    offenders.push(format!("{}:{}: {}", p.display(), n + 1, l));
                }
            }
        }
        assert!(
            offenders.is_empty(),
            "developer paths at run time:\n{}",
            offenders.join("\n")
        );
    }

    /// A Mac without Java has a `/usr/bin/java` all the same. It counts only
    /// when it has a Java to start, or the download would never be offered.
    #[test]
    fn the_java_of_a_mac_without_java_does_not_count() {
        let dir = scratch("mac-stub");
        let homes = [dir.join("none"), dir.clone()];
        let stub = Path::new("/usr/bin/java");
        assert!(empty_java_stub("macos", stub, &homes));
        assert!(!empty_java_stub("linux", stub, &homes));
        let own = Path::new("/opt/homebrew/opt/openjdk/bin/java");
        assert!(!empty_java_stub("macos", own, &homes));
        let bin = dir.join("temurin-21.jdk/Contents/Home/bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(
            bin.join(format!("java{}", std::env::consts::EXE_SUFFIX)),
            "",
        )
        .unwrap();
        assert!(!empty_java_stub("macos", stub, &homes));
        let _ = std::fs::remove_dir_all(dir);
    }
}
