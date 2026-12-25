//! A BApp's bundle: a zip file with the extension, a manifest and
//! PortSwigger's signature. Read, checked and unpacked here for the store.
//!
//! The signature (`BappSignature.sig`) is RSA, PKCS #1 v1.5 with SHA-256,
//! over the contents of all other files in the order of the zip's directory
//! (#1676). The store's bundles all carry one: 40 were tried on 2026-12-25,
//! the most used, the oldest and some of each kind.

use std::path::{Path, PathBuf};

/// Why a store step failed, in words for the event log and the tab.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreError(pub String);

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for StoreError {}

impl From<String> for StoreError {
    fn from(s: String) -> Self {
        StoreError(s)
    }
}

impl From<&str> for StoreError {
    fn from(s: &str) -> Self {
        StoreError(s.to_string())
    }
}

impl From<webprobe_support::maven::FetchError> for StoreError {
    fn from(e: webprobe_support::maven::FetchError) -> Self {
        StoreError(e.to_string())
    }
}

/// The file of a bundle that holds its signature.
const SIGNATURE: &str = "BappSignature.sig";

/// The most a bundle's files are together, to check its signature. More than
/// [`ENTRY_MAX`]: a Java BApp is loaded as it is and not unpacked here, and one
/// of the store has a JAR of 113 MB.
const SIGNED_MAX: usize = 512 << 20;

/// A public key that signs bundles.
pub(crate) struct Signer {
    modulus: [u8; 128],
}

/// PortSwigger's key for the BApp Store. Its exponent is 65537.
#[rustfmt::skip]
pub(crate) const PORTSWIGGER: Signer = Signer {
    modulus: [
        0x88, 0x86, 0xac, 0x63, 0x7f, 0x63, 0xd4, 0xc1, 0x5c, 0x58, 0x5f, 0xee,
        0xfb, 0x78, 0x20, 0xbc, 0xb1, 0x8b, 0xf9, 0xa5, 0xd5, 0x40, 0x96, 0xba,
        0x99, 0xb2, 0x56, 0x47, 0x37, 0x27, 0x43, 0x81, 0x03, 0xb6, 0xee, 0xe7,
        0xd7, 0x11, 0xbf, 0x8d, 0xfd, 0x1e, 0x9c, 0x65, 0xe4, 0xa8, 0x4b, 0x3a,
        0xf8, 0xe1, 0x08, 0x29, 0x3c, 0xce, 0xae, 0x08, 0x9f, 0xf4, 0xd4, 0xd5,
        0x4c, 0x0b, 0xe5, 0xdc, 0xfe, 0x0e, 0x6c, 0x69, 0xa0, 0x96, 0x9b, 0x2e,
        0xf3, 0xb0, 0x83, 0x07, 0x09, 0xfe, 0x9b, 0x8e, 0xdf, 0x3c, 0x7b, 0x93,
        0xad, 0x7e, 0x4d, 0xf7, 0x61, 0xc6, 0xe6, 0xa1, 0xdf, 0xd9, 0xb6, 0x1e,
        0x9b, 0xf4, 0xa0, 0xd2, 0x99, 0x3c, 0x13, 0x5c, 0x3e, 0x59, 0xd7, 0x69,
        0x41, 0xab, 0xa3, 0x47, 0xbf, 0x15, 0xb8, 0x9a, 0xca, 0x92, 0x79, 0x48,
        0x98, 0xed, 0x7c, 0x4f, 0xe0, 0x92, 0x16, 0x5d,
    ],
};

/// Whether `bundle` is what `signer` signed as serial `serial` of the BApp
/// `uuid`. The manifest is signed too, so a bundle of another BApp, or an
/// older one of this, does not pass for it.
pub(crate) fn check(
    bundle: &[u8],
    uuid: &str,
    serial: u32,
    signer: &Signer,
) -> Result<(), StoreError> {
    let entries = zip_entries(bundle)?;
    let mut names = std::collections::HashSet::new();
    if let Some(twice) = entries.iter().find(|e| !names.insert(e.name.as_str())) {
        return Err(format!("{}: twice in the bundle", twice.name).into());
    }
    let signature = entries
        .iter()
        .find(|e| e.name == SIGNATURE)
        .ok_or("the bundle is not signed by PortSwigger")?;
    let signature = read_entry(bundle, signature)?;
    let mut signed = Vec::new();
    for e in &entries {
        if e.name != SIGNATURE && !e.name.ends_with('/') {
            append_entry(bundle, e, SIGNED_MAX - signed.len(), &mut signed)?;
        }
    }
    let key = ring::signature::RsaPublicKeyComponents {
        n: &signer.modulus[..],
        e: &[1, 0, 1][..],
    };
    // The store signs with 1024 bits.
    let algorithm = &ring::signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY;
    key.verify(algorithm, &signed, &signature)
        .map_err(|_| "PortSwigger's signature does not match the bundle: it was changed")?;
    let manifest = manifest(bundle).ok_or("the bundle has no manifest")?;
    let has = |name| manifest_value(&manifest, name).unwrap_or("none");
    if !has("Uuid").eq_ignore_ascii_case(uuid) || has("SerialVersion") != serial.to_string() {
        return Err(format!(
            "the bundle is another one than the store's list names: {} (serial {})",
            has("Name"),
            has("SerialVersion")
        )
        .into());
    }
    Ok(())
}

/// The bundle's manifest (BappManifest.bmf), if it has one.
fn manifest(zip: &[u8]) -> Option<String> {
    let manifest = zip_entries(zip)
        .ok()?
        .into_iter()
        .find(|e| e.name.eq_ignore_ascii_case("BappManifest.bmf"))?;
    let text = read_entry(zip, &manifest).ok()?;
    Some(String::from_utf8_lossy(&text).into_owned())
}

/// The value of a line `name: value` of a manifest.
fn manifest_value<'a>(manifest: &'a str, name: &str) -> Option<&'a str> {
    manifest
        .lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(':'))
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

/// The manifest's EntryPoint, if it has one.
pub(crate) fn entry_point(zip: &[u8]) -> Option<String> {
    let manifest = manifest(zip)?;
    manifest_value(&manifest, "EntryPoint").map(|e| e.replace('\\', "/"))
}

struct ZipEntry {
    name: String,
    method: u16,
    compressed: usize,
    size: usize,
    local_offset: usize,
}

fn u16_at(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(i..i + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(i..i + 4)?.try_into().ok()?))
}

/// The entries of a zip file, from its central directory. The directory must
/// lie right before the end record, and the record end the file, so that Java,
/// which reads the bundle later, cannot find another directory in it.
fn zip_entries(zip: &[u8]) -> Result<Vec<ZipEntry>, StoreError> {
    let bad = || StoreError::from("the bundle is not a readable zip file".to_string());
    let start = zip.len().saturating_sub(22 + 65_535);
    let eocd = (start..zip.len().saturating_sub(21))
        .rev()
        .find(|&i| zip[i..].starts_with(b"PK\x05\x06"))
        .ok_or_else(bad)?;
    let comment = u16_at(zip, eocd + 20).ok_or_else(bad)? as usize;
    if eocd + 22 + comment != zip.len() {
        return Err(bad());
    }
    let count = u16_at(zip, eocd + 10).ok_or_else(bad)? as usize;
    let mut at = u32_at(zip, eocd + 16).ok_or_else(bad)? as usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        if !zip.get(at..).is_some_and(|r| r.starts_with(b"PK\x01\x02")) {
            return Err(bad());
        }
        let method = u16_at(zip, at + 10).ok_or_else(bad)?;
        let compressed = u32_at(zip, at + 20).ok_or_else(bad)? as usize;
        let size = u32_at(zip, at + 24).ok_or_else(bad)? as usize;
        let name_len = u16_at(zip, at + 28).ok_or_else(bad)? as usize;
        let extra_len = u16_at(zip, at + 30).ok_or_else(bad)? as usize;
        let comment_len = u16_at(zip, at + 32).ok_or_else(bad)? as usize;
        let local_offset = u32_at(zip, at + 42).ok_or_else(bad)? as usize;
        let name = zip.get(at + 46..at + 46 + name_len).ok_or_else(bad)?;
        out.push(ZipEntry {
            name: String::from_utf8_lossy(name).replace('\\', "/"),
            method,
            compressed,
            size,
            local_offset,
        });
        at += 46 + name_len + extra_len + comment_len;
    }
    if at != eocd {
        return Err(bad());
    }
    Ok(out)
}

/// Largest file unpacked from a bundle.
const ENTRY_MAX: usize = 64 << 20;

fn too_big(e: &ZipEntry, max: usize) -> StoreError {
    StoreError(format!(
        "{}: larger than {} MB; not unpacked",
        e.name,
        max >> 20
    ))
}

/// The unpacked script (.py or .rb) that defines `class BurpExtender`, when
/// exactly one does.
pub(crate) fn script_entry(files: &[PathBuf]) -> Option<PathBuf> {
    let mut hits = files.iter().filter(|f| {
        f.extension().is_some_and(|x| x == "py" || x == "rb")
            && std::fs::read_to_string(f).is_ok_and(|s| {
                s.lines()
                    .any(|l| l.trim_start().starts_with("class BurpExtender"))
            })
    });
    let first = hits.next()?.clone();
    hits.next().is_none().then_some(first)
}

fn read_entry(zip: &[u8], e: &ZipEntry) -> Result<Vec<u8>, StoreError> {
    let mut out = Vec::new();
    append_entry(zip, e, ENTRY_MAX, &mut out)?;
    Ok(out)
}

/// Put one entry's bytes, stored or deflated and at most `max` of them, at
/// the end of `out`.
fn append_entry(zip: &[u8], e: &ZipEntry, max: usize, out: &mut Vec<u8>) -> Result<(), StoreError> {
    let bad = || StoreError::from(format!("{}: unreadable in the bundle", e.name));
    let at = e.local_offset;
    if !zip.get(at..).is_some_and(|r| r.starts_with(b"PK\x03\x04")) {
        return Err(bad());
    }
    let data_at = at
        + 30
        + u16_at(zip, at + 26).ok_or_else(bad)? as usize
        + u16_at(zip, at + 28).ok_or_else(bad)? as usize;
    let data = zip.get(data_at..data_at + e.compressed).ok_or_else(bad)?;
    match e.method {
        0 if data.len() > max => Err(too_big(e, max)),
        0 => {
            out.extend_from_slice(data);
            Ok(())
        }
        8 => {
            use std::io::Read as _;
            if e.size > max {
                return Err(too_big(e, max));
            }
            // Deflate gains at most about 1,032 to 1: a size the data cannot
            // reach is not worth the memory.
            out.reserve(e.size.min(data.len().saturating_mul(1032)));
            let read = flate2::read::DeflateDecoder::new(data)
                .take(max as u64 + 1)
                .read_to_end(out)
                .map_err(|_| bad())?;
            // A cut entry is an error, never a shorter file (#1679).
            if read > max {
                return Err(too_big(e, max));
            }
            if read != e.size {
                return Err(bad());
            }
            Ok(())
        }
        _ => Err(format!(
            "{}: compression method {} is not supported",
            e.name, e.method
        )
        .into()),
    }
}

/// Unpack a zip into `dest`; returns the files written. Entries that would
/// land outside `dest` are refused.
pub(crate) fn unzip(zip: &[u8], dest: &Path) -> Result<Vec<PathBuf>, StoreError> {
    let mut files = Vec::new();
    let mut total = 0usize;
    for e in zip_entries(zip)? {
        if e.name.ends_with('/') {
            continue;
        }
        let rel = Path::new(&e.name);
        // A colon is a drive or a second stream of a file on Windows.
        if e.name.contains([':', '\0'])
            || rel.is_absolute()
            || rel
                .components()
                .any(|c| !matches!(c, std::path::Component::Normal(_)))
        {
            return Err(format!("{}: the bundle names a file outside its folder", e.name).into());
        }
        let bytes = read_entry(zip, &e)?;
        total += bytes.len();
        if total > 256 << 20 {
            return Err("the bundle unpacks to more than 256 MB".into());
        }
        let path = dest.join(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|err| format!("{}: {err}", parent.display()))?;
        }
        std::fs::write(&path, bytes).map_err(|err| format!("{}: {err}", path.display()))?;
        files.push(path);
    }
    Ok(files)
}

/// A zip for the tests here and in the store's.
#[cfg(test)]
/// Each file is stored or deflated.
pub(crate) fn zip_of(files: &[(&str, &[u8], bool)]) -> Vec<u8> {
    use std::io::Write as _;
    let (mut out, mut central) = (Vec::new(), Vec::new());
    for (name, data, deflate) in files {
        let body = if *deflate {
            let mut enc =
                flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
            enc.write_all(data).unwrap();
            enc.finish().unwrap()
        } else {
            data.to_vec()
        };
        let method: u16 = if *deflate { 8 } else { 0 };
        let offset = out.len() as u32;
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&[20, 0, 0, 0]);
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&[0; 8]);
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&body);
        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&[20, 0, 20, 0, 0, 0]);
        central.extend_from_slice(&method.to_le_bytes());
        central.extend_from_slice(&[0; 8]);
        central.extend_from_slice(&(body.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&[0; 12]);
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let cd_at = out.len() as u32;
    let n = files.len() as u16;
    out.extend_from_slice(&central);
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&n.to_le_bytes());
    out.extend_from_slice(&n.to_le_bytes());
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&cd_at.to_le_bytes());
    out.extend_from_slice(&[0; 2]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const UUID: &str = "e2a137ad44984ccb908375fa5b2c618d";
    const MANIFEST: &[u8] = b"Uuid: e2a137ad44984ccb908375fa5b2c618d \nSerialVersion: 7\n";

    /// A key made for this test, whose private half is not kept, and what it
    /// signed: the manifest above and then "the code".
    #[rustfmt::skip]
    const TEST_KEY: Signer = Signer {
        modulus: [
            0xb1, 0x16, 0x5a, 0xb7, 0xb0, 0x11, 0xa8, 0x33, 0xad, 0x2f, 0x21, 0x0c,
            0x79, 0xd9, 0x7f, 0xbe, 0x40, 0x59, 0x1f, 0x82, 0x90, 0x16, 0x98, 0xc1,
            0x19, 0xe8, 0x25, 0xeb, 0x30, 0x7a, 0x44, 0x73, 0xac, 0xa7, 0xef, 0xf8,
            0x71, 0x70, 0xe4, 0x8a, 0xbc, 0x93, 0xd9, 0xaf, 0x7d, 0x3d, 0x72, 0x61,
            0xc1, 0xc0, 0x87, 0x0a, 0xa2, 0x0a, 0x39, 0x6e, 0x1f, 0x06, 0x2e, 0x3d,
            0x4f, 0x7a, 0xaf, 0x31, 0x38, 0x86, 0x23, 0x06, 0x42, 0x16, 0x57, 0xad,
            0xfc, 0x52, 0x33, 0x49, 0x12, 0xc6, 0x39, 0xb0, 0x6f, 0x69, 0x1f, 0xc0,
            0x97, 0xcd, 0x17, 0x57, 0xad, 0x7d, 0x22, 0x43, 0xb6, 0xe7, 0x9a, 0xcc,
            0x65, 0x47, 0x8b, 0xb5, 0xfd, 0x0d, 0xa1, 0x43, 0x88, 0x6b, 0x78, 0x22,
            0x71, 0x0c, 0xa8, 0x5d, 0x12, 0xc0, 0x87, 0x78, 0xb9, 0xda, 0xf3, 0x6a,
            0x46, 0x3a, 0x44, 0xf7, 0x43, 0x8c, 0x1d, 0x0f,
        ],
    };
    #[rustfmt::skip]
    const TEST_SIGNATURE: &[u8] = &[
        0x79, 0x19, 0x13, 0xb7, 0xd7, 0x00, 0xc6, 0x70, 0x7e, 0x3f, 0x0f, 0xa7,
        0x5b, 0xb6, 0x04, 0xc0, 0xa5, 0xb3, 0x04, 0xec, 0x30, 0x59, 0x4c, 0x81,
        0xc9, 0x11, 0xae, 0x00, 0x82, 0xf8, 0xab, 0x0b, 0xdc, 0x30, 0x83, 0x62,
        0xec, 0x04, 0xfe, 0x56, 0x36, 0x3c, 0x76, 0x62, 0xcf, 0xec, 0x3e, 0x26,
        0x68, 0x0f, 0x90, 0xb4, 0x50, 0xff, 0x27, 0x0a, 0x25, 0xcc, 0x6b, 0x14,
        0xe4, 0x01, 0x78, 0x77, 0xa2, 0xaf, 0x2d, 0xd4, 0xb4, 0xb7, 0xf0, 0xd9,
        0xb8, 0x9e, 0x41, 0xe8, 0xe8, 0xaa, 0x3d, 0xf0, 0x84, 0x84, 0x20, 0x5c,
        0x93, 0x78, 0xb0, 0x15, 0x11, 0x1e, 0xcb, 0x13, 0x87, 0x9b, 0x0d, 0x56,
        0x6f, 0xb5, 0x9d, 0xbe, 0xb4, 0x17, 0x8a, 0x7f, 0x2d, 0x9d, 0x23, 0xa0,
        0x16, 0xa8, 0xa6, 0x8d, 0x7c, 0x68, 0x90, 0x9d, 0x18, 0x7e, 0xc4, 0x9e,
        0xe2, 0xb3, 0x44, 0xc3, 0x14, 0xc7, 0xf1, 0x14,
    ];

    #[test]
    fn a_signed_bundle_passes_and_any_change_to_it_does_not() {
        let manifest = ("BappManifest.bmf", MANIFEST, true);
        let code = ("a.jar", &b"the code"[..], false);
        let signature = (SIGNATURE, TEST_SIGNATURE, false);
        let test = |files: &[(&str, &[u8], bool)], uuid: &str, serial: u32| {
            let checked = check(&zip_of(files), uuid, serial, &TEST_KEY);
            checked.map_err(|e| e.0)
        };
        // Wherever the signature lies, and with a folder's own entry.
        assert_eq!(test(&[manifest, code, signature], UUID, 7), Ok(()));
        let folder = ("lib/", &b""[..], false);
        assert_eq!(test(&[signature, folder, manifest, code], UUID, 7), Ok(()));

        let changed = [
            vec![manifest, ("a.jar", b"the c0de", false), signature],
            vec![manifest, code, ("b.jar", b"more", false), signature],
            vec![code, manifest, signature],
            vec![manifest, signature],
            vec![manifest, code, (SIGNATURE, b"", false)],
        ];
        for files in changed {
            let err = test(&files, UUID, 7).unwrap_err();
            assert!(err.contains("does not match"), "{err}");
        }
        let err = test(&[manifest, code], UUID, 7).unwrap_err();
        assert!(err.contains("not signed"), "{err}");
        let err = test(&[manifest, code, signature, ("a.jar", b"", false)], UUID, 7).unwrap_err();
        assert!(err.contains("twice"), "{err}");
        // Signed, but another BApp or another version than was asked for.
        for (uuid, serial) in [("c".repeat(32).as_str(), 7), (UUID, 8)] {
            let err = test(&[manifest, code, signature], uuid, serial).unwrap_err();
            assert!(err.contains("another one"), "{err}");
        }
        // Another key's signature is not PortSwigger's.
        let zip = zip_of(&[manifest, code, signature]);
        assert!(check(&zip, UUID, 7, &PORTSWIGGER).is_err());
    }

    /// The store's own bundles, which are not in the repository:
    ///
    ///     WEBPROBE_BAPP_BUNDLES=DIR cargo test -p webprobe-core --lib \
    ///         store_bundles_are_signed -- --ignored --nocapture
    #[test]
    #[ignore = "reads bundles downloaded from the store"]
    fn store_bundles_are_signed() {
        let dir = std::env::var("WEBPROBE_BAPP_BUNDLES").expect("WEBPROBE_BAPP_BUNDLES");
        let mut checked = 0;
        for file in std::fs::read_dir(dir).unwrap().flatten() {
            let bundle = std::fs::read(file.path()).unwrap();
            if !bundle.starts_with(b"PK\x03\x04") {
                continue;
            }
            let manifest = manifest(&bundle).unwrap();
            let uuid = manifest_value(&manifest, "Uuid").unwrap();
            let serial = manifest_value(&manifest, "SerialVersion").unwrap();
            let result = check(&bundle, uuid, serial.parse().unwrap(), &PORTSWIGGER);
            assert_eq!(result, Ok(()), "{}", file.path().display());
            checked += 1;
        }
        println!("{checked} bundles are signed");
        assert!(checked > 0);
    }

    #[test]
    fn bytes_after_or_between_the_zips_parts_are_refused() {
        let zip = zip_of(&[("a.txt", b"hello", false)]);
        assert_eq!(zip_entries(&zip).unwrap().len(), 1);
        assert!(zip_entries(&[&zip[..], b"x"].concat()).is_err());
        assert!(zip_entries(&[b"x", &zip[..]].concat()).is_err());
        let end = zip.len() - 22;
        assert!(zip_entries(&[&zip[..end], b"x", &zip[end..]].concat()).is_err());
    }

    #[test]
    fn python_bundles_unpack_to_their_entry_point() {
        let zip = zip_of(&[
            (
                "BappManifest.bmf",
                b"Uuid: x\nEntryPoint: src/main.py\n",
                false,
            ),
            ("src/main.py", b"from burp import IBurpExtender\n", true),
            ("src/util.py", b"x = 1\n", true),
        ]);
        assert_eq!(entry_point(&zip).as_deref(), Some("src/main.py"));
        let dir = std::env::temp_dir().join(format!("wp-bapp-unzip-{}", std::process::id()));
        let files = unzip(&zip, &dir).unwrap();
        assert_eq!(files.len(), 3);
        assert_eq!(
            std::fs::read_to_string(dir.join("src/main.py")).unwrap(),
            "from burp import IBurpExtender\n"
        );
        let evil = zip_of(&[("../escape.py", b"x", false)]);
        assert!(unzip(&evil, &dir).is_err(), "no file outside the folder");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn without_an_entry_point_only_the_file_defining_burp_extender_is_loaded() {
        let dir = std::env::temp_dir().join(format!("wp-bapp-entry-{}", std::process::id()));
        let zip = zip_of(&[
            ("helpers.py", b"def f():\n    pass\n", false),
            (
                "ext.py",
                b"from burp import IBurpExtender\nclass BurpExtender(IBurpExtender):\n    pass\n",
                true,
            ),
        ]);
        let files = unzip(&zip, &dir).unwrap();
        assert_eq!(script_entry(&files), Some(dir.join("ext.py")));
        // Two candidates, or none: no guess.
        let two = zip_of(&[
            ("a.py", b"class BurpExtender: pass\n", false),
            ("b.py", b"class BurpExtender: pass\n", false),
        ]);
        let dir2 = dir.join("two");
        assert_eq!(script_entry(&unzip(&two, &dir2).unwrap()), None);
        let none = zip_of(&[("a.py", b"x = 1\n", false)]);
        assert_eq!(
            script_entry(&unzip(&none, &dir.join("none")).unwrap()),
            None
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_entry_larger_than_the_cap_is_an_error_not_a_cut_file() {
        let e = ZipEntry {
            name: "big.jar".into(),
            method: 8,
            compressed: 0,
            size: ENTRY_MAX + 1,
            local_offset: 0,
        };
        let zip = zip_of(&[("big.jar", b"", true)]);
        let err = read_entry(&zip, &e).unwrap_err();
        assert!(err.0.contains("larger than"), "{err}");
    }

    #[test]
    fn malformed_bundles_are_refused() {
        assert!(zip_entries(b"PK\x03\x04 not really a zip").is_err());
        assert!(zip_entries(b"").is_err());
        let ok = zip_of(&[("a.txt", b"hello", true)]);
        // Cut in the middle of the data: the central directory is gone.
        assert!(zip_entries(&ok[..ok.len() / 2]).is_err());
    }
}
