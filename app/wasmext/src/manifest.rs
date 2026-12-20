//! The `extension.toml` manifest every Wasm extension carries next to its
//! module, and the verification a load passes before any runtime sees the
//! bytes. Parsing is strict: an unknown key or a grant this build does not
//! know fails the load, so an extension written against a newer WebProbe
//! never silently loses capabilities on an older one.

use std::path::{Path, PathBuf};

use sha2::Digest as _;

/// The manifest file name the add dialog and catalogue point at.
pub const MANIFEST_FILE: &str = "extension.toml";
/// Largest manifest read. A manifest is a handful of lines; this is a
/// guard against a directory entry that is not one.
pub const MAX_MANIFEST_BYTES: u64 = 64 * 1024;
/// Largest Wasm module read. The cap exists so a load has a bound; a
/// passive-check extension is a few hundred kilobytes of Rust.
pub const MAX_MODULE_BYTES: u64 = 32 * 1024 * 1024;
/// The only manifest format version this build reads. A manifest naming
/// any other version fails closed, like an unknown key or grant.
pub const MANIFEST_VERSION: u32 = 1;

/// A capability grant this build knows how to honour. The list is closed:
/// deserializing an unknown variant fails the whole load. Phase 1 grants
/// only the diagnostic log; the passive-check surface (registering checks,
/// filing issues, reading the exchange) needs no grant, and WASI is not
/// linked at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Grant {
    /// Write to the extension diagnostics log the extension page shows.
    Log,
}

/// The parsed `extension.toml`. `deny_unknown_fields` keeps a manifest
/// written for a newer build from being read as less than it asked for.
#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// Manifest format version: [`MANIFEST_VERSION`] is the only one this
    /// build reads; a missing or unknown version fails the load.
    pub version: u32,
    /// Display name shown on the Extensions tab. The installed list's
    /// entry carries no name (its source path is the identity), so there
    /// is nothing to match this against.
    pub name: String,
    /// Module file name relative to the manifest, never a path: no
    /// separators, no `..`, so the manifest cannot point the loader at a
    /// file outside its directory.
    pub module: String,
    /// Lowercase hex SHA-256 of the module file, verified at every load.
    pub sha256: String,
    /// Capability grants the extension asks for. Every entry must be one
    /// this build knows; phase 1 knows only `log`.
    #[serde(default)]
    pub grants: Vec<Grant>,
}

/// A Wasm extension whose manifest parsed and whose module verified.
pub struct Verified {
    pub manifest: Manifest,
    pub module_bytes: Vec<u8>,
    pub manifest_path: PathBuf,
    pub module_path: PathBuf,
}

#[derive(Debug, thiserror::Error)]
pub enum WasmExtError {
    #[error("read {path}: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("{path} is {size} bytes, over the {max}-byte limit")]
    TooLarge { path: PathBuf, size: u64, max: u64 },
    #[error("manifest {path}: {reason}")]
    Manifest { path: PathBuf, reason: String },
    #[error("manifest {path} names module '{module}', which is not a plain file name")]
    ModulePath { path: PathBuf, module: String },
    #[error("module {path} sha256 is {actual}, manifest says {expected}")]
    Sha256Mismatch {
        path: PathBuf,
        expected: String,
        actual: String,
    },
}

fn read_capped(path: &Path, max: u64) -> Result<Vec<u8>, WasmExtError> {
    // Stat first: a file already over the cap is never read into memory.
    let size = std::fs::metadata(path)
        .map_err(|source| WasmExtError::Read {
            path: path.to_path_buf(),
            source,
        })?
        .len();
    if size > max {
        return Err(WasmExtError::TooLarge {
            path: path.to_path_buf(),
            size,
            max,
        });
    }
    let bytes = std::fs::read(path).map_err(|source| WasmExtError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    // The file could have grown between the stat and the read.
    if bytes.len() as u64 > max {
        return Err(WasmExtError::TooLarge {
            path: path.to_path_buf(),
            size: bytes.len() as u64,
            max,
        });
    }
    Ok(bytes)
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let digest = sha2::Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

fn parse_manifest(manifest_path: &Path) -> Result<Manifest, WasmExtError> {
    let manifest_bytes = read_capped(manifest_path, MAX_MANIFEST_BYTES)?;
    let text = String::from_utf8(manifest_bytes).map_err(|_| WasmExtError::Manifest {
        path: manifest_path.to_path_buf(),
        reason: "not UTF-8".into(),
    })?;
    let manifest: Manifest = toml::from_str(&text).map_err(|error| WasmExtError::Manifest {
        path: manifest_path.to_path_buf(),
        reason: error.to_string(),
    })?;
    if manifest.version != MANIFEST_VERSION {
        return Err(WasmExtError::Manifest {
            path: manifest_path.to_path_buf(),
            reason: format!(
                "manifest version {} is not supported (this build reads version {MANIFEST_VERSION})",
                manifest.version
            ),
        });
    }
    if manifest.name.is_empty() {
        return Err(WasmExtError::Manifest {
            path: manifest_path.to_path_buf(),
            reason: "name is empty".into(),
        });
    }
    Ok(manifest)
}

fn module_path(manifest: &Manifest, manifest_path: &Path) -> Result<PathBuf, WasmExtError> {
    let module = Path::new(&manifest.module);
    if module.file_name().and_then(|name| name.to_str()) != Some(manifest.module.as_str())
        || manifest.module == ".."
    {
        return Err(WasmExtError::ModulePath {
            path: manifest_path.to_path_buf(),
            module: manifest.module.clone(),
        });
    }
    let dir = manifest_path.parent().unwrap_or_else(|| Path::new("."));
    Ok(dir.join(&manifest.module))
}

/// The module a manifest names, without reading the module itself. The
/// file watcher uses this to know what to watch.
pub fn module_path_for(manifest_path: &Path) -> Result<PathBuf, WasmExtError> {
    let manifest = parse_manifest(manifest_path)?;
    module_path(&manifest, manifest_path)
}

/// Read and verify the Wasm extension whose manifest is `manifest_path`:
/// parse the manifest strictly, then read the named module from the same
/// directory, cap it, and check its SHA-256 against the manifest. Nothing
/// is executed and no runtime is involved; the returned bytes are proven,
/// not trusted.
pub fn load_verified(manifest_path: &Path) -> Result<Verified, WasmExtError> {
    let manifest = parse_manifest(manifest_path)?;
    let module_path = module_path(&manifest, manifest_path)?;
    let module_bytes = read_capped(&module_path, MAX_MODULE_BYTES)?;
    let actual = sha256_hex(&module_bytes);
    if actual != manifest.sha256 {
        return Err(WasmExtError::Sha256Mismatch {
            path: module_path,
            expected: manifest.sha256.clone(),
            actual,
        });
    }
    Ok(Verified {
        manifest,
        module_bytes,
        manifest_path: manifest_path.to_path_buf(),
        module_path,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    }

    fn extension_dir(module: &[u8]) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let sha = sha256_hex(module);
        let manifest = format!(
            "version = 1\nname = \"demo\"\nmodule = \"demo.wasm\"\nsha256 = \"{sha}\"\ngrants = [\"log\"]\n"
        );
        write(dir.path(), MANIFEST_FILE, manifest.as_bytes());
        write(dir.path(), "demo.wasm", module);
        let manifest_path = dir.path().join(MANIFEST_FILE);
        (dir, manifest_path)
    }

    fn edit_manifest(manifest_path: &Path, from: &str, to: &str) {
        let manifest = std::fs::read_to_string(manifest_path)
            .unwrap()
            .replace(from, to);
        std::fs::write(manifest_path, manifest).unwrap();
    }

    #[test]
    fn verifies_a_well_formed_extension() {
        let (_dir, manifest_path) = extension_dir(b"\0asm demo bytes");
        let verified = load_verified(&manifest_path).unwrap();
        assert_eq!(verified.manifest.name, "demo");
        assert_eq!(verified.manifest.grants, vec![Grant::Log]);
        assert_eq!(verified.module_bytes, b"\0asm demo bytes");
        assert!(verified.module_path.ends_with("demo.wasm"));
    }

    #[test]
    fn module_path_for_reads_no_module_bytes() {
        let (_dir, manifest_path) = extension_dir(b"module");
        // The module the manifest names is gone; only the manifest is read.
        std::fs::remove_file(_dir.path().join("demo.wasm")).unwrap();
        let path = module_path_for(&manifest_path).unwrap();
        assert!(path.ends_with("demo.wasm"));
    }

    #[test]
    fn rejects_an_unknown_manifest_key() {
        let (_dir, manifest_path) = extension_dir(b"module");
        let manifest = std::fs::read_to_string(&manifest_path).unwrap() + "network = true\n";
        std::fs::write(&manifest_path, manifest).unwrap();
        assert!(matches!(
            load_verified(&manifest_path),
            Err(WasmExtError::Manifest { .. })
        ));
    }

    #[test]
    fn rejects_an_unknown_grant() {
        let (_dir, manifest_path) = extension_dir(b"module");
        edit_manifest(&manifest_path, "[\"log\"]", "[\"network\"]");
        assert!(matches!(
            load_verified(&manifest_path),
            Err(WasmExtError::Manifest { .. })
        ));
    }

    #[test]
    fn grants_may_be_omitted() {
        let (_dir, manifest_path) = extension_dir(b"module");
        edit_manifest(&manifest_path, "grants = [\"log\"]\n", "");
        let verified = load_verified(&manifest_path).unwrap();
        assert!(verified.manifest.grants.is_empty());
    }

    #[test]
    fn rejects_a_module_path_with_a_separator() {
        let (_dir, manifest_path) = extension_dir(b"module");
        edit_manifest(&manifest_path, "\"demo.wasm\"", "\"../demo.wasm\"");
        assert!(matches!(
            load_verified(&manifest_path),
            Err(WasmExtError::ModulePath { .. })
        ));
    }

    #[test]
    fn rejects_a_module_path_into_a_subdirectory() {
        let (_dir, manifest_path) = extension_dir(b"module");
        edit_manifest(&manifest_path, "\"demo.wasm\"", "\"sub/demo.wasm\"");
        assert!(matches!(
            load_verified(&manifest_path),
            Err(WasmExtError::ModulePath { .. })
        ));
    }

    #[test]
    fn rejects_a_module_whose_hash_changed() {
        let (dir, manifest_path) = extension_dir(b"module");
        write(dir.path(), "demo.wasm", b"tampered");
        assert!(matches!(
            load_verified(&manifest_path),
            Err(WasmExtError::Sha256Mismatch { .. })
        ));
    }

    #[test]
    fn rejects_an_empty_name() {
        let (_dir, manifest_path) = extension_dir(b"module");
        edit_manifest(&manifest_path, "\"demo\"", "\"\"");
        assert!(matches!(
            load_verified(&manifest_path),
            Err(WasmExtError::Manifest { .. })
        ));
    }

    #[test]
    fn rejects_an_unknown_version() {
        let (_dir, manifest_path) = extension_dir(b"module");
        edit_manifest(&manifest_path, "version = 1", "version = 2");
        assert!(matches!(
            load_verified(&manifest_path),
            Err(WasmExtError::Manifest { .. })
        ));
    }

    #[test]
    fn rejects_a_missing_version() {
        let (_dir, manifest_path) = extension_dir(b"module");
        edit_manifest(&manifest_path, "version = 1\n", "");
        assert!(matches!(
            load_verified(&manifest_path),
            Err(WasmExtError::Manifest { .. })
        ));
    }

    #[test]
    fn read_capped_enforces_its_limit() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(dir.path(), "big", &[0u8; 8]);
        assert!(matches!(
            read_capped(&path, 7),
            Err(WasmExtError::TooLarge {
                size: 8,
                max: 7,
                ..
            })
        ));
        assert_eq!(read_capped(&path, 8).unwrap().len(), 8);
    }
}
