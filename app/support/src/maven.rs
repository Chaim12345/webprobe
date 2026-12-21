//! Published libraries WebProbe fetches from Maven Central on first use
//! instead of reading them from a Burp install: the Montoya API and the
//! legacy burp.* extender API that Java and Python extensions compile and
//! run against. Each is pinned by version and SHA-256, kept in
//! <data dir>/maven/ and downloaded once (curl, HTTPS only).

use std::path::PathBuf;

use sha2::{Digest, Sha256};

/// One pinned jar on Maven Central.
#[derive(Clone, Copy, Debug)]
pub struct Artifact {
    /// Group path (dots as slashes), e.g. net/portswigger/burp/extensions.
    pub group: &'static str,
    pub artifact: &'static str,
    pub version: &'static str,
    /// Lower-case hex SHA-256 of the jar.
    pub sha256: &'static str,
}

/// The Montoya API the embedded bridge compiles against (the same pin as CI).
pub const MONTOYA_API: Artifact = Artifact {
    group: "net/portswigger/burp/extensions",
    artifact: "montoya-api",
    version: "2026.7",
    sha256: "cb852b7b883290fcc1d21b13d80fa10f5b13a0f57335d710d2b1e5956ecb2a94",
};

/// The legacy burp.* interfaces (IBurpExtender and friends) for legacy Java
/// and Python extensions (the same pin as CI, #659).
pub const LEGACY_EXTENDER_API: Artifact = Artifact {
    group: "net/portswigger/burp/extender",
    artifact: "burp-extender-api",
    version: "2.3",
    sha256: "0b9b16048e1a3d10bb8f36219bb7dfa637dad2d54e116199d3506b4174518e54",
};

/// Largest jar accepted (the Montoya API is about 1 MB).
const MAX_BYTES: u64 = 32 << 20;

impl Artifact {
    pub fn file_name(&self) -> String {
        format!("{}-{}.jar", self.artifact, self.version)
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
            .data_dir()
            .join("maven")
            .join(self.file_name())
    }

    /// The cached jar, downloading and checking it first when it is not
    /// there yet.
    pub fn ensure(&self) -> Result<PathBuf, String> {
        let dest = self.cached_path();
        if dest.is_file() {
            return Ok(dest);
        }
        let bytes = curl_get(&self.url())?;
        if !sha256_matches(&bytes, self.sha256) {
            return Err(format!(
                "{} from Maven Central did not match its pinned SHA-256; not used",
                self.file_name()
            ));
        }
        let dir = dest.parent().ok_or("no data directory")?;
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        // A name of its own per download, so two at once cannot interleave.
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let part = dest.with_extension(format!("jar.{}-{n}.part", std::process::id()));
        std::fs::write(&part, &bytes).map_err(|e| format!("{}: {e}", part.display()))?;
        std::fs::rename(&part, &dest).map_err(|e| format!("{}: {e}", dest.display()))?;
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
    let mut err = MONTOYA_API.ensure().err();
    if let Err(e) = LEGACY_EXTENDER_API.ensure() {
        err.get_or_insert(e);
    }
    err
}

fn sha256_matches(bytes: &[u8], want: &str) -> bool {
    let got = Sha256::digest(bytes);
    let hex: String = got.iter().map(|b| format!("{b:02x}")).collect();
    hex.eq_ignore_ascii_case(want)
}

fn curl_get(url: &str) -> Result<Vec<u8>, String> {
    let out = std::process::Command::new("curl")
        .args(["--silent", "--show-error", "--fail", "--location"])
        .args(["--proto", "=https", "--max-time", "120"])
        .args(["--max-filesize", &MAX_BYTES.to_string()])
        .arg("--")
        .arg(url)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("could not run curl to download {url}: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "download of {url} failed: {}",
            err.trim().trim_start_matches("curl: ")
        ));
    }
    Ok(out.stdout)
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
}
