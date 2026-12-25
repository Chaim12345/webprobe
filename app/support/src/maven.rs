//! Published libraries WebProbe fetches from Maven Central on first use
//! instead of reading them from a Burp install: the Montoya API and the
//! legacy burp.* extender API that Java and Python extensions compile and
//! run against. Each is pinned by version and SHA-256, kept in
//! <data dir>/maven/ and downloaded once (curl, HTTPS only).

use std::path::PathBuf;

use sha2::{Digest, Sha256};

/// Why a download failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FetchError(pub String);

impl std::fmt::Display for FetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for FetchError {}

impl From<String> for FetchError {
    fn from(s: String) -> Self {
        FetchError(s)
    }
}

impl From<&str> for FetchError {
    fn from(s: &str) -> Self {
        FetchError(s.to_string())
    }
}

/// One pinned jar on Maven Central.
#[derive(Clone, Copy, Debug)]
pub struct Artifact {
    /// Group path (dots as slashes), e.g. net/portswigger/burp/extensions.
    pub group: &'static str,
    pub artifact: &'static str,
    pub version: &'static str,
    /// Which jar of the artifact: empty for the classes, else `sources` or
    /// `javadoc`.
    pub classifier: &'static str,
    /// Lower-case hex SHA-256 of the jar.
    pub sha256: &'static str,
}

/// The Montoya API the embedded bridge compiles against (the same pin as CI).
pub const MONTOYA_API: Artifact = Artifact {
    group: "net/portswigger/burp/extensions",
    artifact: "montoya-api",
    version: "2026.7",
    classifier: "",
    sha256: "cb852b7b883290fcc1d21b13d80fa10f5b13a0f57335d710d2b1e5956ecb2a94",
};

/// The Java source of [`MONTOYA_API`], to write extensions with.
pub const MONTOYA_SOURCES: Artifact = Artifact {
    classifier: "sources",
    sha256: "31dbf68437b69a276690c8d4d3542cdfe6cff2963968cc1f4312d4f31bc46da0",
    ..MONTOYA_API
};

/// The documentation of [`MONTOYA_API`].
pub const MONTOYA_JAVADOC: Artifact = Artifact {
    classifier: "javadoc",
    sha256: "0d0c185935dffcba752722317f9eafa8bff0d3736c3fd42a53966c20a2d978de",
    ..MONTOYA_API
};

/// The legacy burp.* interfaces (IBurpExtender and friends) for legacy Java
/// and Python extensions (the same pin as CI, #659).
pub const LEGACY_EXTENDER_API: Artifact = Artifact {
    group: "net/portswigger/burp/extender",
    artifact: "burp-extender-api",
    version: "2.3",
    classifier: "",
    sha256: "0b9b16048e1a3d10bb8f36219bb7dfa637dad2d54e116199d3506b4174518e54",
};

/// Jython for Python extensions and BApps (owner decision 2026-12-21:
/// downloaded when none is set). SHA-256 as Maven Central publishes it.
pub const JYTHON_STANDALONE: Artifact = Artifact {
    group: "org/python",
    artifact: "jython-standalone",
    version: "2.7.4",
    classifier: "",
    sha256: "1fba1769effcc8b19f5e10436bc8274a158ce988559f257927c24c73bb137f3c",
};

/// Largest jar accepted (Jython standalone is about 50 MB).
const MAX_BYTES: u64 = 128 << 20;

/// One download at a time per process, so two features asking for the
/// same jar at once fetch it once; the second finds it cached.
static FETCH: std::sync::Mutex<()> = std::sync::Mutex::new(());

impl Artifact {
    pub fn file_name(&self) -> String {
        let dash = if self.classifier.is_empty() { "" } else { "-" };
        let (artifact, version) = (self.artifact, self.version);
        format!("{artifact}-{version}{dash}{}.jar", self.classifier)
    }

    pub fn url(&self) -> String {
        format!(
            "https://repo1.maven.org/maven2/{}/{}/{}/{}",
            self.group,
            self.artifact,
            self.version,
            self.file_name()
        )
    }

    /// Where the jar is kept once downloaded.
    pub fn cached_path(&self) -> PathBuf {
        crate::paths::Lookup::process()
            .maven_dir()
            .join(self.file_name())
    }

    /// The cached jar, downloading and checking it first when it is not
    /// there yet.
    pub fn ensure(&self) -> Result<PathBuf, FetchError> {
        self.ensure_at(self.cached_path(), &curl_get)
    }

    /// [`Self::ensure`] with the jar kept at `dest` and fetched with `get`.
    fn ensure_at(
        &self,
        dest: PathBuf,
        get: &dyn Fn(&str) -> Result<Vec<u8>, FetchError>,
    ) -> Result<PathBuf, FetchError> {
        if dest.is_file() {
            return Ok(dest);
        }
        let _one = FETCH.lock().unwrap_or_else(|p| p.into_inner());
        if dest.is_file() {
            return Ok(dest);
        }
        let bytes = get(&self.url())?;
        if !sha256_matches(&bytes, self.sha256) {
            return Err(format!(
                "{} from Maven Central did not match its pinned SHA-256; not used",
                self.file_name()
            )
            .into());
        }
        let dir = dest.parent().ok_or("no data directory")?;
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        // A name of its own per download, so two at once cannot interleave.
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let part = dest.with_extension(format!("jar.{}-{n}.part", std::process::id()));
        std::fs::write(&part, &bytes).map_err(|e| format!("{}: {e}", part.display()))?;
        crate::files::replace(&part, &dest).map_err(|e| format!("{}: {e}", dest.display()))?;
        Ok(dest)
    }
}

/// Download the pinned Montoya and legacy extender APIs the first time a
/// feature needs them, unless WEBPROBE_BURP_JAR names the API jar. Returns
/// the download error, if any, for the "API not found" message.
pub fn ensure_extension_apis() -> Option<String> {
    if std::env::var_os("WEBPROBE_BURP_JAR").is_some() {
        return None;
    }
    // In this order, and the second only after the first: the legacy
    // interfaces are of no use without the API.
    (MONTOYA_API.ensure())
        .and_then(|_| LEGACY_EXTENDER_API.ensure())
        .err()
        .map(|e| e.0)
}

/// [`crate::paths::montoya_jar`] after downloading the pinned API from
/// Maven Central when it is not cached yet ([`ensure_extension_apis`]).
/// For features about to run Java code; a check that only asks whether the
/// API is there uses `paths::montoya_jar`, which never touches the network.
pub fn montoya_jar_fetching() -> Result<PathBuf, crate::paths::Missing> {
    ensure_extension_apis();
    crate::paths::montoya_jar()
}

fn sha256_matches(bytes: &[u8], want: &str) -> bool {
    let got = Sha256::digest(bytes);
    let hex: String = got.iter().map(|b| format!("{b:02x}")).collect();
    hex.eq_ignore_ascii_case(want)
}

fn curl_get(url: &str) -> Result<Vec<u8>, FetchError> {
    let limit = crate::curl::Limit {
        bytes: MAX_BYTES,
        seconds: 600,
    };
    crate::curl::get(url, limit).map_err(|e| format!("download of {url} failed: {e}").into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_and_hash_checks() {
        assert_eq!(
            MONTOYA_API.url(),
            "https://repo1.maven.org/maven2/net/portswigger/burp/extensions/montoya-api/2026.7/montoya-api-2026.7.jar"
        );
        assert_eq!(
            MONTOYA_SOURCES.file_name(),
            "montoya-api-2026.7-sources.jar"
        );
        assert!(
            MONTOYA_JAVADOC
                .url()
                .ends_with("/2026.7/montoya-api-2026.7-javadoc.jar")
        );
        assert!(
            LEGACY_EXTENDER_API
                .cached_path()
                .ends_with("maven/burp-extender-api-2.3.jar")
        );
        // SHA-256 of the empty input.
        assert!(sha256_matches(
            b"",
            "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"
        ));
        assert!(!sha256_matches(b"x", MONTOYA_API.sha256));
    }

    /// #1680: only the pinned bytes are kept, and they are fetched once.
    #[test]
    fn a_jar_is_kept_when_it_is_the_pinned_one() {
        let dir = std::env::temp_dir().join(format!("wp-maven-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let dest = dir.join("maven").join("empty-1.jar");
        let empty = Artifact {
            group: "org/test",
            artifact: "empty",
            version: "1",
            classifier: "",
            // Of no bytes at all.
            sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        };
        let asked = std::cell::RefCell::new(Vec::new());
        let answer = |body: &'static [u8]| {
            let asked = &asked;
            move |url: &str| {
                asked.borrow_mut().push(url.to_string());
                Ok::<_, FetchError>(body.to_vec())
            }
        };
        let err = (empty.ensure_at(dest.clone(), &answer(b"other"))).unwrap_err();
        assert!(err.0.contains("pinned SHA-256"), "{err}");
        assert!(!dest.exists());
        for _ in 0..2 {
            assert_eq!(
                empty.ensure_at(dest.clone(), &answer(b"")),
                Ok(dest.clone())
            );
        }
        assert_eq!(*asked.borrow(), [empty.url(), empty.url()]);
        // Nothing half-written stays beside it.
        assert_eq!(
            std::fs::read_dir(dest.parent().unwrap()).unwrap().count(),
            1
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
