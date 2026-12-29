//! The original files a source map carries, and writing them to a folder.
//!
//! A source map lists file names in `sources` and may carry each file's text
//! in `sourcesContent`. The names come from the site, so they are never used
//! as they are: each is turned into a safe relative path first.

use std::collections::BTreeSet;
use std::io::Write;
use std::path::{Path, PathBuf};

/// The most files taken from one source map.
pub const MAX_FILES: usize = 2_000;
/// The most bytes of file content taken from one source map.
pub const MAX_TOTAL_BYTES: usize = 64 * 1024 * 1024;
/// The longest one part of a path may be, in bytes.
const MAX_PART: usize = 100;
/// The most folders deep a path may be.
const MAX_DEPTH: usize = 16;

/// One original file of a source map.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceFile {
    /// The name as the source map gives it.
    pub name: String,
    /// A safe relative path with `/` between its parts.
    pub path: String,
    /// The file's text.
    pub content: String,
}

/// The files of a source map, and what was left out.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SourceFiles {
    pub files: Vec<SourceFile>,
    /// Names in `sources` that have no content in the map.
    pub without_content: usize,
    /// Files left out because a limit was reached.
    pub over_limit: usize,
}

/// A safe relative path for a name from a source map.
///
/// The scheme (`webpack://`), `.` and `..` parts, leading slashes and drive
/// letters are dropped, and any character that is not plain is replaced with
/// `_`. `n` is the file's place in the map, used when nothing is left.
pub fn safe_path(name: &str, n: usize) -> String {
    let name = name.split(['?', '#']).next().unwrap_or_default();
    let name = match name.find("://") {
        Some(i) => &name[i + 3..],
        None => name,
    };
    let mut parts: Vec<String> = Vec::new();
    for part in name.split(['/', '\\']) {
        let mut clean: String = part
            .chars()
            .map(|c| match c {
                'a'..='z' | 'A'..='Z' | '0'..='9' | '.' | '-' | '_' | '@' | '+' => c,
                _ => '_',
            })
            .take(MAX_PART)
            .collect();
        // Windows does not keep dots at the end of a name.
        while clean.ends_with('.') {
            clean.pop();
        }
        // This also drops `.` and `..`, which are only dots.
        if clean.is_empty() {
            continue;
        }
        // Windows keeps some names for devices, with any extension.
        let stem = clean.split('.').next().unwrap_or_default().to_ascii_uppercase();
        let device = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            || (stem.len() == 4
                && (stem.starts_with("COM") || stem.starts_with("LPT"))
                && stem.ends_with(|c: char| c.is_ascii_digit()));
        if device {
            clean.insert(0, '_');
        }
        parts.push(clean);
    }
    // Keep the end of a very deep path: the file name matters most.
    if parts.len() > MAX_DEPTH {
        parts.drain(..parts.len() - MAX_DEPTH);
    }
    if parts.is_empty() {
        return format!("source_{n}");
    }
    parts.join("/")
}

/// The original files in a source map's JSON text.
///
/// Gives `None` when the text is not a source map. At most [`MAX_FILES`]
/// files and [`MAX_TOTAL_BYTES`] bytes of content are taken. Two names that
/// give the same path get a number added, so no file replaces another.
pub fn source_files(json: &str) -> Option<SourceFiles> {
    let map: serde_json::Value = serde_json::from_str(json).ok()?;
    let sources = map.get("sources")?.as_array()?;
    let contents = map.get("sourcesContent").and_then(|c| c.as_array());
    let mut out = SourceFiles::default();
    let mut used: BTreeSet<String> = BTreeSet::new();
    let mut total = 0usize;
    for (n, name) in sources.iter().enumerate() {
        let Some(name) = name.as_str() else { continue };
        let Some(text) = contents.and_then(|c| c.get(n)).and_then(|t| t.as_str()) else {
            out.without_content += 1;
            continue;
        };
        if out.files.len() >= MAX_FILES || total.saturating_add(text.len()) > MAX_TOTAL_BYTES {
            out.over_limit += 1;
            continue;
        }
        let base = safe_path(name, n);
        let mut path = base.clone();
        let mut copy = 1;
        // Compare without case: some file systems treat `A.js` and `a.js` as one.
        while !used.insert(path.to_ascii_lowercase()) {
            copy += 1;
            path = format!("{base}.{copy}");
        }
        total += text.len();
        out.files.push(SourceFile {
            name: name.chars().take(200).collect(),
            path,
            content: text.to_owned(),
        });
    }
    Some(out)
}

/// Write the files under `dir`, making folders as needed.
///
/// Gives the paths written. A file that already exists is not replaced: that
/// is an error, so nothing outside the new files can be changed.
pub fn write_source_files(dir: &Path, files: &[SourceFile]) -> std::io::Result<Vec<PathBuf>> {
    let mut written = Vec::with_capacity(files.len());
    for file in files {
        // Clean the path again: `files` may not come from `source_files`.
        let rel = safe_path(&file.path, written.len());
        let target = rel.split('/').fold(dir.to_path_buf(), |p, part| p.join(part));
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&target)?
            .write_all(file.content.as_bytes())?;
        written.push(target);
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_map_paths_are_made_safe() {
        assert_eq!(safe_path("webpack:///./src/app.js", 0), "src/app.js");
        assert_eq!(safe_path("../../etc/passwd", 0), "etc/passwd");
        assert_eq!(safe_path("/abs/file.ts", 0), "abs/file.ts");
        assert_eq!(safe_path("C:\\Users\\x\\a.js", 0), "C_/Users/x/a.js");
        assert_eq!(safe_path("..\\..\\win.ini", 0), "win.ini");
        assert_eq!(safe_path("src/a.js?abcd", 0), "src/a.js");
        assert_eq!(safe_path("a/con.txt", 0), "a/_con.txt");
        assert_eq!(safe_path("../..", 7), "source_7");
        assert_eq!(safe_path("", 3), "source_3");
        for name in ["....//x", "a/./../b", "\\\\server\\share\\f", "/..//../x "] {
            let p = safe_path(name, 0);
            assert!(!p.starts_with('/') && !p.contains(':') && !p.contains('\\'));
            assert!(p.split('/').all(|part| !part.is_empty() && part != "." && part != ".."));
        }
    }

    #[test]
    fn source_map_files_are_listed_with_content() {
        let map = r#"{"version":3,"sources":["webpack:///./src/a.js","../a.js","no-content.js","src/A.js"],
            "sourcesContent":["one","two",null,"three"],"mappings":""}"#;
        let got = source_files(map).unwrap();
        let paths: Vec<&str> = got.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(paths, ["src/a.js", "a.js", "src/A.js.2"]);
        assert_eq!(got.files[0].content, "one");
        assert_eq!(got.files[0].name, "webpack:///./src/a.js");
        assert_eq!(got.without_content, 1);
        assert_eq!(got.over_limit, 0);
        assert!(source_files("not json").is_none());
        assert!(source_files(r#"{"version":3}"#).is_none());
    }

    #[test]
    fn source_map_file_count_is_capped() {
        let names: Vec<String> = (0..MAX_FILES + 5).map(|n| format!("f{n}.js")).collect();
        let texts: Vec<&str> = names.iter().map(|_| "x").collect();
        let map = serde_json::json!({"sources": names, "sourcesContent": texts}).to_string();
        let got = source_files(&map).unwrap();
        assert_eq!(got.files.len(), MAX_FILES);
        assert_eq!(got.over_limit, 5);
    }

    #[test]
    fn source_map_files_are_written_inside_the_folder() {
        let dir = std::env::temp_dir().join(format!(
            "webprobe-source-files-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let map = r#"{"sources":["webpack:///../../src/app.js","/etc/x.conf"],
            "sourcesContent":["let a = 1;","secret"]}"#;
        let files = source_files(map).unwrap().files;
        let written = write_source_files(&dir, &files).unwrap();
        assert_eq!(written, [dir.join("src").join("app.js"), dir.join("etc").join("x.conf")]);
        assert_eq!(std::fs::read_to_string(&written[0]).unwrap(), "let a = 1;");
        // A path that was not cleaned is cleaned when it is written.
        let bad = SourceFile {
            name: String::new(),
            path: "../../outside.js".into(),
            content: "x".into(),
        };
        let written = write_source_files(&dir, std::slice::from_ref(&bad)).unwrap();
        assert_eq!(written, [dir.join("outside.js")]);
        // An existing file is not replaced.
        assert!(write_source_files(&dir, &[bad]).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
