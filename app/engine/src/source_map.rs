//! Source maps: which one a script names, the original files one holds, and
//! where those are written so that they can be read as a source tree.
//!
//! The file names come from the site under test, so [`Originals`] makes a
//! plain relative path of each: no name leads out of the folder or archive
//! the files are written to.

use std::collections::{BTreeMap, BTreeSet};
use std::hash::{Hash, Hasher};
use std::io::Write;
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;
use webprobe_support::util;

/// A longer map is not read.
const MAX_MAP: usize = 64 * 1024 * 1024;
/// Most files taken from one map.
const MAX_FILES: usize = 20_000;
/// Longest part of a path, in bytes, and most parts of one.
const MAX_PART: usize = 120;
const MAX_DEPTH: usize = 32;

/// One original file a source map names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceFile {
    /// As the map gives it, with its `sourceRoot`.
    pub name: String,
    /// The file's text, when the map carries it.
    pub text: Option<String>,
}

/// The source map a script names: its last `sourceMappingURL` comment, or
/// the response's `SourceMap` header.
pub fn reference(script: &str, headers: &[(String, String)]) -> Option<String> {
    static RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?://|/\*)[#@][ \t]*sourceMappingURL=([^\s'"*]+)"#)
            .expect("source map comment pattern")
    });
    RE.captures_iter(script)
        .last()
        .map(|c| c[1].to_string())
        .or_else(|| {
            ["SourceMap", "X-SourceMap"]
                .iter()
                .find_map(|h| util::get_header(headers, h))
        })
}

/// The map written into the script itself: the JSON of a Base64 `data:`
/// reference.
pub fn inline(reference: &str) -> Option<String> {
    let (_, data) = reference.strip_prefix("data:")?.split_once("base64,")?;
    let json =
        base64::Engine::decode(&base64::engine::general_purpose::STANDARD, data.trim()).ok()?;
    Some(String::from_utf8_lossy(&json).into_owned())
}

/// The files of the source map `json`, those of its sections included.
/// `None` when it is no source map or names no file.
pub fn files(json: &str) -> Option<Vec<SourceFile>> {
    if json.len() > MAX_MAP {
        return None;
    }
    // A line that keeps other sites from reading the JSON as a script.
    let json = json.trim_start_matches('\u{feff}').trim_start();
    let json = match json.strip_prefix(")]}") {
        Some(rest) => rest.split_once('\n')?.1,
        None => json,
    };
    if !json.trim_start().starts_with('{') {
        return None;
    }
    let map: serde_json::Value = serde_json::from_str(json).ok()?;
    let mut out = Vec::new();
    match map.get("sections").and_then(|s| s.as_array()) {
        Some(sections) => {
            for map in sections.iter().filter_map(|s| s.get("map")) {
                add_files(map, &mut out);
            }
        }
        None => add_files(&map, &mut out),
    }
    (!out.is_empty()).then_some(out)
}

fn add_files(map: &serde_json::Value, out: &mut Vec<SourceFile>) {
    let list = |name: &str| map.get(name).and_then(|v| v.as_array());
    let root = map
        .get("sourceRoot")
        .and_then(|r| r.as_str())
        .unwrap_or_default();
    let texts = list("sourcesContent");
    for (n, name) in list("sources").into_iter().flatten().enumerate() {
        if out.len() >= MAX_FILES {
            return;
        }
        let Some(name) = name.as_str() else { continue };
        out.push(SourceFile {
            name: match root {
                "" => name.to_string(),
                root => format!("{}/{name}", root.trim_end_matches('/')),
            },
            text: texts
                .and_then(|t| t.get(n))
                .and_then(|t| t.as_str())
                .map(str::to_string),
        });
    }
}

/// Whether a response is a script: by its type, or by the ending of `path`.
pub fn is_script(content_type: &str, path: &str) -> bool {
    let kind = content_type.to_ascii_lowercase();
    let path = path.split(['?', '#']).next().unwrap_or(path);
    let path = path.to_ascii_lowercase();
    !kind.contains("html")
        && (kind.contains("javascript")
            || kind.contains("ecmascript")
            || [".js", ".mjs", ".cjs"].iter().any(|x| path.ends_with(x)))
}

/// The original files collected from source maps, by the path each is
/// written to.
#[derive(Default, Debug)]
pub struct Originals {
    files: BTreeMap<String, String>,
    /// The paths taken, in lower case: some file systems do not tell the
    /// cases apart.
    taken: BTreeSet<String>,
    folders: BTreeSet<String>,
    /// The number the last file of a name got, so that many of one name do
    /// not each count from the start, and the digests of their texts.
    tries: BTreeMap<Vec<String>, (usize, BTreeSet<u64>)>,
    /// How many of a map's files came without their text.
    pub without_text: usize,
}

impl Originals {
    /// Take the files of the response `resp` to `url`, when it is a source
    /// map or a script with its map inside. Returns the address of the map
    /// when it is a script that names one.
    pub fn add_response(&mut self, resp: &[u8], url: &str) -> Option<String> {
        let parts = util::parse_http(resp);
        if parts.status.split_whitespace().next() != Some("200") {
            return None;
        }
        let kind = util::get_header(&parts.headers, "Content-Type").unwrap_or_default();
        let script = is_script(&kind, url);
        // Reading every image and page as a possible map would be slow.
        let body = &resp[parts.head_len.min(resp.len())..];
        if !script && !url.split(['?', '#']).next()?.ends_with(".map") && !kind.contains("json") {
            return None;
        }
        let encoded = ["Transfer-Encoding", "Content-Encoding"]
            .iter()
            .any(|h| util::get_header(&parts.headers, h).is_some());
        let body = if encoded {
            webprobe_codec::codec::decoded_body(resp)
        } else {
            body.to_vec()
        };
        let text = String::from_utf8_lossy(&body);
        if !script {
            self.add(files(&text).unwrap_or_default());
            return None;
        }
        let reference = reference(&text, &parts.headers)?;
        if reference.starts_with("data:") {
            let files = inline(&reference).and_then(|json| files(&json));
            self.add(files.unwrap_or_default());
            return None;
        }
        webprobe_js_static::js_static::resolve(url, &reference)
    }

    /// Take the files that come with their text.
    pub fn add(&mut self, files: Vec<SourceFile>) {
        for file in files {
            match file.text {
                Some(text) => self.put(&file.name, text),
                None => self.without_text += 1,
            }
        }
    }

    /// Every file: its path, with `/` between the parts, and its text.
    pub fn files(&self) -> impl Iterator<Item = (&str, &str)> {
        self.files.iter().map(|(p, t)| (p.as_str(), t.as_str()))
    }

    pub fn len(&self) -> usize {
        self.files.len()
    }

    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    fn put(&mut self, name: &str, text: String) {
        let parts = parts_of(name);
        let mut digest = std::collections::hash_map::DefaultHasher::new();
        text.hash(&mut digest);
        let (last, texts) = self.tries.entry(parts.clone()).or_insert((1, BTreeSet::new()));
        // The same file from another bundle.
        if !texts.insert(digest.finish()) {
            return;
        }
        for n in *last.. {
            let mut path = numbered(&parts, n);
            // A file has the name of one of its folders.
            if folders_of(&path.to_lowercase()).any(|f| self.taken.contains(f)) {
                path = format!("{}~{n}/{}", parts[0], parts[1..].join("/"));
            }
            let low = path.to_lowercase();
            if self.taken.contains(&low)
                || self.folders.contains(&low)
                || folders_of(&low).any(|f| self.taken.contains(f))
            {
                continue;
            }
            self.folders.extend(folders_of(&low).map(str::to_string));
            self.taken.insert(low);
            self.files.insert(path, text);
            *last = n;
            return;
        }
    }

    /// Write the files below `folder`, which must be new or empty: nothing
    /// that is there is replaced.
    pub fn write_to(&self, folder: &Path) -> std::io::Result<()> {
        std::fs::create_dir_all(folder)?;
        if std::fs::read_dir(folder)?.next().is_some() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "the folder is not empty",
            ));
        }
        for (path, text) in self.files() {
            let to = folder.join(path);
            if let Some(parent) = to.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::File::create_new(&to)?.write_all(text.as_bytes())?;
        }
        Ok(())
    }
}

/// The parts of a relative path for the source file `name`, such as
/// `webpack://app/./src/a.ts?1f2e`: without scheme, query and steps up.
fn parts_of(name: &str) -> Vec<String> {
    let name = name.split_once("://").map_or(name, |(_, rest)| rest);
    let name = name.split('?').next().unwrap_or(name);
    let parts: Vec<String> = name
        .split(['/', '\\'])
        .filter_map(safe_part)
        .collect();
    let from = parts.len().saturating_sub(MAX_DEPTH);
    if parts.is_empty() {
        return vec!["source".into()];
    }
    parts[from..].to_vec()
}

/// One part of a path as every file system takes it.
fn safe_part(part: &str) -> Option<String> {
    let mut out = String::new();
    for c in part.chars() {
        if out.len() + c.len_utf8() > MAX_PART {
            break;
        }
        out.push(match c {
            '<' | '>' | ':' | '"' | '|' | '?' | '*' => '_',
            c if c.is_control() => '_',
            c => c,
        });
    }
    // Windows drops these at the end; "." and ".." go with them.
    let out = out.trim().trim_end_matches(['.', ' ']);
    if out.is_empty() {
        return None;
    }
    let stem = out.split('.').next().unwrap_or(out).to_ascii_uppercase();
    let device = ["CON", "PRN", "AUX", "NUL"].contains(&stem.as_str())
        || (stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.ends_with(|c: char| c.is_ascii_digit()));
    Some(if device {
        format!("_{out}")
    } else {
        out.to_string()
    })
}

/// Every folder `path` lies in.
fn folders_of(path: &str) -> impl Iterator<Item = &str> {
    path.match_indices('/').map(|(i, _)| &path[..i])
}

/// The path of `parts`, for the `n`th file of that name with `~n` before
/// the ending of the file name.
fn numbered(parts: &[String], n: usize) -> String {
    let path = parts.join("/");
    if n == 1 {
        return path;
    }
    let from = path.rfind('/').map_or(0, |i| i + 1);
    match path[from..].rfind('.') {
        Some(dot) if dot > 0 => {
            let (stem, end) = path.split_at(from + dot);
            format!("{stem}~{n}{end}")
        }
        _ => format!("{path}~{n}"),
    }
}

#[cfg(test)]
mod tests;
