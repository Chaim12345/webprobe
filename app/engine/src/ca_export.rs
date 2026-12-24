//! Writing the CA certificate to a folder the user chose (#1038): one
//! writer for Discover, Proxy settings and `webprobe-headless --export-ca`.

use std::path::{Path, PathBuf};

/// The file names the CA is exported under, as PEM and DER.
pub const PEM_NAME: &str = "webprobe-ca.pem";
pub const DER_NAME: &str = "webprobe-ca.der";

/// The file a CA export into `dir` writes. An empty folder means the working
/// directory.
pub fn target(dir: &str, name: &str) -> PathBuf {
    let dir = dir.trim();
    Path::new(if dir.is_empty() { "." } else { dir }).join(name)
}

/// Write one CA export into `dir`, as [`target`] names it. A folder that does
/// not exist is an error, not created. The error names the file it could not
/// write.
pub fn write_ca(dir: &str, name: &str, bytes: &[u8]) -> std::io::Result<PathBuf> {
    let path = target(dir, name);
    std::fs::write(&path, bytes)
        .map(|()| path.clone())
        .map_err(|e| {
            std::io::Error::new(e.kind(), format!("Could not write {}: {e}", path.display()))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A folder made for this test alone: never one that was already there.
    fn fresh_dir() -> PathBuf {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        loop {
            let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let dir = std::env::temp_dir()
                .join(format!("wp-ca-export-{}-{nanos}-{n}", std::process::id()));
            if std::fs::create_dir(&dir).is_ok() {
                return dir;
            }
        }
    }

    /// #1038: the CA export goes to the chosen folder; a folder that does
    /// not exist is reported, not created.
    #[test]
    fn ca_export_writes_to_the_chosen_folder() {
        let dir = fresh_dir();
        let path = write_ca(&format!(" {} ", dir.display()), PEM_NAME, b"PEM").unwrap();
        assert_eq!(path, dir.join(PEM_NAME));
        assert_eq!(std::fs::read(&path).unwrap(), b"PEM");
        let missing = dir.join("nope");
        let err = write_ca(&missing.display().to_string(), PEM_NAME, b"PEM")
            .unwrap_err()
            .to_string();
        assert!(err.contains("Could not write"), "{err}");
        assert!(!missing.exists());
        // Only what this test made is removed.
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }
}
