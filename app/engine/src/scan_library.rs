//! R-11: Burp's scan configuration library. Configurations are kept as
//! Burp's own JSON tree (`crawler` / `scanner` / `description`), so every
//! key, including ones WebProbe does not know, is stored and exported
//! unchanged. The library's read-only built-in configurations are
//! WebProbe's own (`scan_library_builtin::builtins`); nothing is read
//! from a Burp install for them. [`load_builtin`] still reads Burp's own
//! set from a directory or jar the user points at, for comparison tests.
//!
//! Combining (burp.Zhw5.Zx / Zibv / Zbqe.Zm): Burp's scan launcher loads a
//! library configuration onto the settings being edited; each option model
//! reads its key with the current value as the fallback (for example
//! burp.Zb1q:107 `var1.Zn("scanner.insertion_point_types.insert_http_headers",
//! this.ZpM())`, burp.Zmzw:95-99 for the scan types), so a key the loaded
//! configuration sets replaces the current value and every other key is
//! left alone. Loading several in turn is therefore a per-key overlay in
//! load order, the last one winning (burp.Zxm6.Ze:606-631 is the same rule
//! for trees: replace by key, append new keys). Arrays (selected issues,
//! parameter lists) are single values: a later list replaces the earlier
//! one whole.

use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
pub use webprobe_support::files::file_name_for;

use serde_json::{Map, Value};

use webprobe_support::paths::BurpResources;

/// A configuration file larger than this is rejected (Burp's largest
/// built-in, "Audit checks - critical issues only", is about 30 KB).
pub const MAX_CONFIG_BYTES: usize = 1 << 20;

/// One library entry.
#[derive(Clone, Debug, PartialEq)]
pub struct LibraryConfig {
    /// File name without `.json` (Burp's library name, burp.Zb2v / Zsnv).
    pub name: String,
    /// The configuration as Burp's JSON object.
    pub tree: Value,
    /// One of Burp's built-in configurations (read-only in the library).
    pub built_in: bool,
}

impl LibraryConfig {
    /// The library's "Functions" column: whether the configuration has
    /// crawl and/or audit settings.
    pub fn functions(&self) -> (bool, bool) {
        (
            self.tree.get("crawler").is_some(),
            self.tree.get("scanner").is_some(),
        )
    }

    /// Burp's JSON for export (pretty-printed, keys as loaded).
    pub fn to_burp_json(&self) -> String {
        serde_json::to_string_pretty(&self.tree).unwrap_or_else(|_| "{}".into())
    }

    /// The configuration's leaf settings as dotted key paths
    /// (`scanner.issues_reported.scan_type_passive`), `description` left out.
    pub fn setting_paths(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Value::Object(m) = &self.tree {
            for (k, v) in m {
                if k != "description" {
                    leaf_paths(k, v, &mut out);
                }
            }
        }
        out
    }
}

fn leaf_paths(prefix: &str, v: &Value, out: &mut Vec<String>) {
    match v {
        Value::Object(m) if !m.is_empty() => {
            for (k, c) in m {
                leaf_paths(&format!("{prefix}.{k}"), c, out);
            }
        }
        _ => out.push(prefix.to_string()),
    }
}

/// The JSON type a known setting must have.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    Bool,
    Int,
    Str,
    List,
    Object,
}

/// Settings whose type is checked on load (a wrong type rejects the file,
/// as Burp's schema would). Every other key is accepted and kept as is.
const TYPED: &[(&str, Kind)] = &[
    ("crawler", Kind::Object),
    ("scanner", Kind::Object),
    ("description", Kind::Object),
    ("crawler.crawl_limits.maximum_crawl_time", Kind::Int),
    ("crawler.crawl_limits.maximum_request_count", Kind::Int),
    ("crawler.crawl_limits.maximum_unique_locations", Kind::Int),
    ("crawler.crawl_optimization.crawl_strategy", Kind::Str),
    ("crawler.crawl_optimization.maximum_link_depth", Kind::Int),
    ("crawler.customization.parse_api_definitions", Kind::Bool),
    ("crawler.customization.request_robots_txt", Kind::Bool),
    ("crawler.customization.request_sitemap", Kind::Bool),
    ("crawler.customization.submit_forms", Kind::Bool),
    (
        "crawler.customization.allow_out_of_scope_resources",
        Kind::Bool,
    ),
    (
        "crawler.customization.allow_all_pointer_cursor_elements",
        Kind::Bool,
    ),
    ("crawler.customization.request_speculative", Kind::Bool),
    ("crawler.customization.maximum_speculative_links", Kind::Int),
    ("crawler.customization.customize_user_agent", Kind::Bool),
    ("crawler.customization.user_agent", Kind::Str),
    (
        "crawler.login_functions.attempt_to_self_register_a_user",
        Kind::Bool,
    ),
    ("crawler.login_functions.trigger_login_failures", Kind::Bool),
    ("scanner.audit_optimization.scan_speed", Kind::Str),
    ("scanner.audit_optimization.scan_accuracy", Kind::Str),
    (
        "scanner.audit_optimization.maximum_crawl_and_audit_time",
        Kind::Int,
    ),
    ("scanner.issues_reported.scan_type_passive", Kind::Bool),
    ("scanner.issues_reported.scan_type_light_active", Kind::Bool),
    (
        "scanner.issues_reported.scan_type_medium_active",
        Kind::Bool,
    ),
    (
        "scanner.issues_reported.scan_type_intrusive_active",
        Kind::Bool,
    ),
    (
        "scanner.issues_reported.scan_type_javascript_analysis",
        Kind::Bool,
    ),
    (
        "scanner.issues_reported.select_individual_issues",
        Kind::Bool,
    ),
    (
        "scanner.issues_reported.scan_only_selected_issues",
        Kind::Bool,
    ),
    ("scanner.issues_reported.selected_issues", Kind::List),
    (
        "scanner.javascript_analysis.use_static_analysis",
        Kind::Bool,
    ),
    (
        "scanner.javascript_analysis.max_static_time_per_item",
        Kind::Int,
    ),
    (
        "scanner.insertion_point_types.insert_url_params",
        Kind::Bool,
    ),
    (
        "scanner.insertion_point_types.insert_body_params",
        Kind::Bool,
    ),
    ("scanner.insertion_point_types.insert_cookies", Kind::Bool),
    (
        "scanner.insertion_point_types.insert_param_name",
        Kind::Bool,
    ),
    (
        "scanner.insertion_point_types.insert_http_headers",
        Kind::Bool,
    ),
    (
        "scanner.insertion_point_types.insert_entire_body",
        Kind::Bool,
    ),
    (
        "scanner.insertion_point_types.insert_url_path_folders",
        Kind::Bool,
    ),
    (
        "scanner.insertion_point_types.insert_url_path_filename",
        Kind::Bool,
    ),
    (
        "scanner.misc_insertion_point_options.use_nested_insertion_points",
        Kind::Bool,
    ),
    (
        "scanner.misc_insertion_point_options.max_insertion_points_per_base_request",
        Kind::Int,
    ),
    (
        "scanner.misc_insertion_point_options.create_insertion_points_for_all_array_elements",
        Kind::Bool,
    ),
    (
        "scanner.ignored_insertion_points.skip_all_tests_for_parameters",
        Kind::List,
    ),
    (
        "scanner.ignored_insertion_points.skip_server_side_injection_for_parameters",
        Kind::List,
    ),
];

fn kind_ok(kind: Kind, v: &Value) -> bool {
    match kind {
        Kind::Bool => v.is_boolean(),
        Kind::Int => v.is_i64() || v.is_u64(),
        Kind::Str => v.is_string(),
        Kind::List => v.is_array(),
        Kind::Object => v.is_object(),
    }
}

/// Parse one configuration file (Burp JSON). Rejects: oversize input,
/// invalid JSON, a top level that is not an object, a known setting of the
/// wrong type, and selected-issue entries without a `type_index` Burp could
/// read. Unknown keys are kept.
pub use webprobe_support::scan_filter::*;

/// Why a scan configuration file was refused. The text names the file.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    #[error("{name}: larger than {limit} bytes")]
    TooLarge { name: String, limit: usize },
    #[error("{name}: not valid JSON ({reason})")]
    NotJson { name: String, reason: String },
    #[error("{0}: a scan configuration is a JSON object")]
    NotAnObject(String),
    /// A known setting of the wrong type.
    #[error("{name}: {path} has the wrong type (expected {expected})")]
    WrongType {
        name: String,
        path: String,
        expected: String,
    },
    #[error("{name}: selected_issues[{index}] has no valid type_index")]
    BadTypeIndex { name: String, index: usize },
    #[error("a scan configuration needs a name")]
    NoName,
}

/// Callers that report text keep working with `?`.
impl From<ConfigError> for String {
    fn from(error: ConfigError) -> String {
        error.to_string()
    }
}

pub fn parse_config(
    name: &str,
    bytes: &[u8],
    built_in: bool,
) -> Result<LibraryConfig, ConfigError> {
    if bytes.len() > MAX_CONFIG_BYTES {
        return Err(ConfigError::TooLarge {
            name: name.to_string(),
            limit: MAX_CONFIG_BYTES,
        });
    }
    let tree: Value = serde_json::from_slice(bytes).map_err(|e| ConfigError::NotJson {
        name: name.to_string(),
        reason: e.to_string(),
    })?;
    if !tree.is_object() {
        return Err(ConfigError::NotAnObject(name.to_string()));
    }
    for (path, kind) in TYPED {
        if let Some(v) = get_path(&tree, path)
            && !kind_ok(*kind, v)
        {
            return Err(ConfigError::WrongType {
                name: name.to_string(),
                path: path.to_string(),
                expected: format!("{kind:?}"),
            });
        }
    }
    if let Some(Value::Array(items)) = get_path(&tree, "scanner.issues_reported.selected_issues") {
        for (i, it) in items.iter().enumerate() {
            if parse_type_index(it.get("type_index")).is_none() {
                return Err(ConfigError::BadTypeIndex {
                    name: name.to_string(),
                    index: i,
                });
            }
        }
    }
    let name = name.trim();
    if name.is_empty() {
        return Err(ConfigError::NoName);
    }
    Ok(LibraryConfig {
        name: name.to_string(),
        tree,
        built_in,
    })
}

/// Loading result: every configuration that parsed, and one message per
/// file that did not (shown in the library, never fatal).
#[derive(Debug, Default)]
pub struct LoadReport {
    pub configs: Vec<LibraryConfig>,
    pub errors: Vec<String>,
}

/// Burp's built-in configurations from `src`, sorted by name.
pub fn load_builtin(src: &BurpResources) -> Result<LoadReport, ResourceError> {
    let files = match src {
        BurpResources::Dir(d) => dir_json_files(d)?,
        BurpResources::Jar(j) => jar_files(j, "resources/BuiltInConfigs/")?,
    };
    let mut rep = LoadReport::default();
    for (name, bytes) in files {
        match parse_config(&name, &bytes, true) {
            Ok(c) => rep.configs.push(c),
            Err(e) => rep.errors.push(e.to_string()),
        }
    }
    rep.configs.sort_by_key(|a| a.name.to_lowercase());
    Ok(rep)
}

/// Burp's default scan settings (Preferences/AuditDefaults.json and
/// CrawlDefaults.json, merged), when `src` has them.
pub fn load_burp_defaults(src: &BurpResources) -> Option<Value> {
    let files: Vec<(String, Vec<u8>)> = match src {
        BurpResources::Dir(d) => {
            let prefs = d.parent()?.join("Preferences");
            ["AuditDefaults", "CrawlDefaults"]
                .iter()
                .filter_map(|n| {
                    read_capped_file(&prefs.join(format!("{n}.json")))
                        .ok()
                        .map(|b| (n.to_string(), b))
                })
                .collect()
        }
        BurpResources::Jar(j) => jar_files(j, "resources/Preferences/")
            .ok()?
            .into_iter()
            .filter(|(n, _)| n == "AuditDefaults" || n == "CrawlDefaults")
            .collect(),
    };
    let mut out = Value::Object(Map::new());
    let mut any = false;
    for (_, b) in files {
        if let Ok(v @ Value::Object(_)) = serde_json::from_slice::<Value>(&b) {
            overlay(&mut out, &v);
            any = true;
        }
    }
    any.then_some(out)
}

/// Overlay `top` onto `base`: objects merge key by key, any other value
/// (including arrays) replaces. `description` is library metadata and is
/// not merged.
pub fn overlay(base: &mut Value, top: &Value) {
    let Value::Object(t) = top else {
        *base = top.clone();
        return;
    };
    if !base.is_object() {
        *base = Value::Object(Map::new());
    }
    let Value::Object(b) = base else { return };
    for (k, v) in t {
        if k == "description" {
            continue;
        }
        match (b.get_mut(k), v) {
            (Some(slot @ Value::Object(_)), Value::Object(_)) => overlay_inner(slot, v),
            _ => {
                b.insert(k.clone(), v.clone());
            }
        }
    }
}

fn overlay_inner(base: &mut Value, top: &Value) {
    if let (Value::Object(b), Value::Object(t)) = (base, top) {
        for (k, v) in t {
            match (b.get_mut(k), v) {
                (Some(slot @ Value::Object(_)), Value::Object(_)) => overlay_inner(slot, v),
                _ => {
                    b.insert(k.clone(), v.clone());
                }
            }
        }
    }
}

/// The settings a scan runs with: `defaults` (Burp's, when found) with
/// each configuration overlaid in order, the last one winning per key.
pub fn combine(defaults: Option<&Value>, configs: &[&LibraryConfig]) -> Value {
    let mut out = defaults
        .cloned()
        .unwrap_or_else(|| Value::Object(Map::new()));
    for c in configs {
        overlay(&mut out, &c.tree);
    }
    out
}

fn read_capped_file(p: &Path) -> Result<Vec<u8>, String> {
    let f = std::fs::File::open(p).map_err(|e| format!("{}: {e}", p.display()))?;
    let mut out = Vec::new();
    f.take(MAX_CONFIG_BYTES as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|e| format!("{}: {e}", p.display()))?;
    Ok(out)
}

/// `(name without .json, bytes)` for each `*.json` in `dir`. Files over the
/// cap are returned truncated past the cap so `parse_config` rejects them.
/// Why a resource directory or jar could not be listed. The text is what the
/// library shows.
#[derive(Debug, thiserror::Error)]
pub enum ResourceError {
    #[error("{path}: {source}")]
    Io {
        path: String,
        source: std::io::Error,
    },
    #[error("{path}: not a zip file (no end of central directory)")]
    NotZip { path: String },
    #[error("{path}: truncated end record")]
    TruncatedEnd { path: String },
    #[error("{path}: zip64 archives are not supported")]
    Zip64 { path: String },
    #[error("{path}: central directory out of range")]
    DirectoryOutOfRange { path: String },
}

impl From<ResourceError> for String {
    fn from(error: ResourceError) -> String {
        error.to_string()
    }
}

fn dir_json_files(dir: &Path) -> Result<Vec<(String, Vec<u8>)>, ResourceError> {
    let rd = std::fs::read_dir(dir).map_err(|source| ResourceError::Io {
        path: dir.display().to_string(),
        source,
    })?;
    let mut out = Vec::new();
    for e in rd.flatten() {
        let p = e.path();
        if p.extension().is_some_and(|x| x == "json") && p.is_file() {
            let name = p
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            match read_capped_file(&p) {
                Ok(b) => out.push((name, b)),
                Err(e) => out.push((name, e.into_bytes())),
            }
        }
    }
    Ok(out)
}

fn le16(b: &[u8], at: usize) -> Option<usize> {
    b.get(at..at + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]) as usize)
}

fn le32(b: &[u8], at: usize) -> Option<u64> {
    b.get(at..at + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as u64)
}

/// The `*.json` entries directly under `prefix` in a jar (zip): reads the
/// central directory and only those entries (stored or deflated). Zip64
/// archives are not supported (burpsuite.jar is a plain zip).
fn jar_files(jar: &Path, prefix: &str) -> Result<Vec<(String, Vec<u8>)>, ResourceError> {
    jar_read(
        jar,
        |name| {
            name.strip_prefix(prefix)
                .filter(|rest| !rest.contains('/'))
                .and_then(|rest| rest.strip_suffix(".json"))
                .map(str::to_string)
        },
        MAX_CONFIG_BYTES,
    )
}

/// The entries of a jar (zip) that `wanted_as` names, each read up to `max`
/// bytes: reads the central directory and only those entries (stored or
/// deflated).
fn jar_read(
    jar: &Path,
    wanted_as: impl Fn(&str) -> Option<String>,
    max: usize,
) -> Result<Vec<(String, Vec<u8>)>, ResourceError> {
    let path = || jar.display().to_string();
    let io = |source: std::io::Error| ResourceError::Io {
        path: path(),
        source,
    };
    let mut f = std::fs::File::open(jar).map_err(io)?;
    let len = f.metadata().map_err(io)?.len();
    let tail_len = len.min(22 + 65_535);
    f.seek(SeekFrom::Start(len - tail_len)).map_err(io)?;
    let mut tail = vec![0u8; tail_len as usize];
    f.read_exact(&mut tail).map_err(io)?;
    let eocd = (0..tail.len().saturating_sub(21))
        .rev()
        .find(|&i| tail[i..i + 4] == *b"PK\x05\x06")
        .ok_or_else(|| ResourceError::NotZip { path: path() })?;
    let cd_size =
        le32(&tail, eocd + 12).ok_or_else(|| ResourceError::TruncatedEnd { path: path() })?;
    let cd_off =
        le32(&tail, eocd + 16).ok_or_else(|| ResourceError::TruncatedEnd { path: path() })?;
    if cd_off == 0xFFFF_FFFF || cd_size == 0xFFFF_FFFF {
        return Err(ResourceError::Zip64 { path: path() });
    }
    if cd_size > 64 << 20 || cd_off + cd_size > len {
        return Err(ResourceError::DirectoryOutOfRange { path: path() });
    }
    f.seek(SeekFrom::Start(cd_off)).map_err(io)?;
    let mut cd = vec![0u8; cd_size as usize];
    f.read_exact(&mut cd).map_err(io)?;
    let mut wanted = Vec::new();
    let mut at = 0usize;
    while at + 46 <= cd.len() && cd[at..at + 4] == *b"PK\x01\x02" {
        let (
            Some(method),
            Some(csize),
            Some(usize_),
            Some(nlen),
            Some(xlen),
            Some(clen),
            Some(loff),
        ) = (
            le16(&cd, at + 10),
            le32(&cd, at + 20),
            le32(&cd, at + 24),
            le16(&cd, at + 28),
            le16(&cd, at + 30),
            le16(&cd, at + 32),
            le32(&cd, at + 42),
        )
        else {
            break;
        };
        let name = String::from_utf8_lossy(cd.get(at + 46..at + 46 + nlen).unwrap_or_default())
            .into_owned();
        if let Some(stem) = wanted_as(&name) {
            wanted.push((stem, method, csize, usize_, loff));
        }
        at += 46 + nlen + xlen + clen;
    }
    let mut out = Vec::new();
    for (stem, method, csize, usize_, loff) in wanted {
        let read = |f: &mut std::fs::File| -> Result<Vec<u8>, String> {
            if csize > max as u64 * 4 || usize_ > max as u64 {
                return Ok(vec![b' '; max + 1]);
            }
            f.seek(SeekFrom::Start(loff)).map_err(|e| e.to_string())?;
            let mut lh = [0u8; 30];
            f.read_exact(&mut lh).map_err(|e| e.to_string())?;
            if lh[..4] != *b"PK\x03\x04" {
                return Err("bad local header".into());
            }
            let skip = le16(&lh, 26).unwrap_or(0) + le16(&lh, 28).unwrap_or(0);
            f.seek(SeekFrom::Current(skip as i64))
                .map_err(|e| e.to_string())?;
            let mut data = vec![0u8; csize as usize];
            f.read_exact(&mut data).map_err(|e| e.to_string())?;
            match method {
                0 => Ok(data),
                8 => {
                    let mut o = Vec::new();
                    flate2::read::DeflateDecoder::new(&data[..])
                        .take(max as u64 + 1)
                        .read_to_end(&mut o)
                        .map_err(|e| e.to_string())?;
                    Ok(o)
                }
                m => Err(format!("compression method {m} not supported")),
            }
        };
        match read(&mut f) {
            Ok(b) => out.push((stem, b)),
            Err(e) => out.push((stem.clone(), e.to_string().into_bytes())),
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------- issue selection

/// Selected, enabled issue types no WebProbe check reports (kept in the
/// configuration, listed as not applied).
pub fn filter_unsupported_selection(f: &IssueFilter) -> Vec<u32> {
    let Some(sel) = &f.selected else {
        return Vec::new();
    };
    sel.iter()
        .filter(|(id, on)| **on && !webprobe_support::scan_filter::type_has_checks(**id))
        .map(|(id, _)| *id)
        .collect()
}

// ---------------------------------------------------------------- applying a configuration

/// The settings WebProbe applies. Every other setting a configuration
/// carries is kept and listed by [`not_applied`].
pub const APPLIED: &[&str] = &[
    "crawler.crawl_limits.maximum_crawl_time",
    "crawler.crawl_limits.maximum_request_count",
    "crawler.crawl_limits.maximum_unique_locations",
    "crawler.crawl_optimization.maximum_link_depth",
    "crawler.customization.parse_api_definitions",
    "crawler.customization.request_robots_txt",
    "crawler.customization.request_sitemap",
    "crawler.customization.submit_forms",
    "crawler.customization.allow_out_of_scope_resources",
    "crawler.customization.allow_all_pointer_cursor_elements",
    "crawler.customization.request_speculative",
    "crawler.customization.maximum_speculative_links",
    "crawler.customization.customize_user_agent",
    "crawler.customization.user_agent",
    "crawler.login_functions.attempt_to_self_register_a_user",
    "crawler.login_functions.trigger_login_failures",
    "scanner.audit_optimization.scan_speed",
    "scanner.audit_optimization.scan_accuracy",
    "scanner.issues_reported.scan_type_passive",
    "scanner.issues_reported.scan_type_light_active",
    "scanner.issues_reported.scan_type_medium_active",
    "scanner.issues_reported.scan_type_intrusive_active",
    "scanner.issues_reported.scan_type_javascript_analysis",
    "scanner.issues_reported.select_individual_issues",
    "scanner.issues_reported.scan_only_selected_issues",
    "scanner.issues_reported.selected_issues",
    "scanner.javascript_analysis.use_static_analysis",
    "scanner.javascript_analysis.max_static_time_per_item",
    "scanner.insertion_point_types.insert_url_params",
    "scanner.insertion_point_types.insert_body_params",
    "scanner.insertion_point_types.insert_cookies",
    "scanner.insertion_point_types.insert_param_name",
    "scanner.insertion_point_types.insert_http_headers",
    "scanner.insertion_point_types.insert_entire_body",
    "scanner.insertion_point_types.insert_url_path_folders",
    "scanner.insertion_point_types.insert_url_path_filename",
    "scanner.misc_insertion_point_options.use_nested_insertion_points",
    "scanner.misc_insertion_point_options.max_insertion_points_per_base_request",
    "scanner.misc_insertion_point_options.create_insertion_points_for_all_array_elements",
    "scanner.ignored_insertion_points.skip_all_tests_for_parameters",
    "scanner.ignored_insertion_points.skip_server_side_injection_for_parameters",
    "scanner.audit_project_option_overrides.connect_timeout",
    "scanner.audit_project_option_overrides.normal_timeout",
    "crawler.crawl_project_option_overrides.connect_timeout",
    "crawler.crawl_project_option_overrides.normal_timeout",
    "scanner.error_handling.consecutive_audit_check_failures_to_skip_insertion_point",
    "scanner.error_handling.consecutive_insertion_point_failures_to_fail_audit_item",
    "scanner.error_handling.number_of_follow_up_passes",
    "scanner.error_handling.pause_task_failed_audit_item_count",
    "scanner.error_handling.pause_task_failed_audit_item_percentage",
    "crawler.error_handling.number_of_follow_up_passes",
    "crawler.error_handling.pause_task_requests_timed_out_count",
    "crawler.error_handling.pause_task_requests_timed_out_percentage",
    // Applied by a live passive crawl task that takes the configuration.
    "crawler.live_passive_crawl.add_item_itself",
    "crawler.live_passive_crawl.add_links",
    "crawler.live_passive_crawl.add_urls_in_scope",
    "crawler.live_passive_crawl.add_same_domain",
    "crawler.live_passive_crawl.add_all_urls",
    "crawler.live_passive_crawl.add_form_submissions",
    "crawler.live_passive_crawl.scope_type",
    "crawler.live_passive_crawl.custom_scope.advanced_mode",
    "crawler.live_passive_crawl.custom_scope.exclude",
    "crawler.live_passive_crawl.custom_scope.include",
    "scanner.modifying_parameter_locations.url_to_body",
    "scanner.modifying_parameter_locations.url_to_cookie",
    "scanner.modifying_parameter_locations.body_to_url",
    "scanner.modifying_parameter_locations.body_to_cookie",
    "scanner.modifying_parameter_locations.cookie_to_url",
    "scanner.modifying_parameter_locations.cookie_to_body",
    "scanner.javascript_analysis.use_dynamic_analysis",
    "scanner.javascript_analysis.max_dynamic_time_per_item",
    "scanner.audit_optimization.follow_redirections",
    "scanner.audit_optimization.consolidate_passive_issues",
    "scanner.audit_optimization.skip_ineffective_checks",
    "scanner.audit_optimization.parallel_crawl_and_audit",
    "scanner.audit_optimization.maintain_session",
    "scanner.audit_optimization.maximum_crawl_and_audit_time",
    "scanner.frequently_occurring_insertion_points.quick_scan_url_params",
    "scanner.frequently_occurring_insertion_points.quick_scan_body_params",
    "scanner.frequently_occurring_insertion_points.quick_scan_cookies",
    "scanner.frequently_occurring_insertion_points.quick_scan_param_name",
    "scanner.frequently_occurring_insertion_points.quick_scan_http_headers",
    "scanner.frequently_occurring_insertion_points.quick_scan_entire_body",
    "scanner.frequently_occurring_insertion_points.quick_scan_url_path_filename",
    "scanner.frequently_occurring_insertion_points.quick_scan_url_path_folders",
];

/// Settings decoded from a Burp tree: the scan configuration and the
/// audit speed / accuracy (0..=2, `Shared::scan_speed` / `scan_accuracy`).
#[derive(Clone, Debug, PartialEq)]
pub struct Applied {
    pub config: crate::scan_config::ScanConfig,
    pub speed: u8,
    pub accuracy: u8,
}

/// Decode `tree` (normally [`crate::scan_config::config_to_tree`] of the current settings
/// with library configurations overlaid). Keys WebProbe does not apply
/// are ignored here and reported by [`not_applied`]; `base` supplies what
/// Burp's format has no key for (switched-off WebProbe checks, the crawl
/// engine).
pub fn tree_to_config(tree: &Value, base: &crate::scan_config::ScanConfig) -> Applied {
    let mut c = base.clone();
    let int = |p: &str| get_path(tree, p).and_then(Value::as_u64);
    let flag = |p: &str| get_path(tree, p).and_then(Value::as_bool);
    if let Some(v) = int("crawler.crawl_limits.maximum_crawl_time") {
        c.crawl.max_minutes = v;
    }
    if let Some(v) = int("crawler.crawl_limits.maximum_request_count") {
        c.crawl.max_requests = v as usize;
    }
    if let Some(v) = int("crawler.crawl_limits.maximum_unique_locations") {
        // 0 is "no limit" in Burp; WebProbe's ceiling is 100000.
        c.crawl.max_locations = if v == 0 {
            100_000
        } else {
            (v as usize).clamp(1, 100_000)
        };
    }
    if let Some(v) =
        get_path(tree, "crawler.crawl_optimization.crawl_strategy").and_then(Value::as_str)
    {
        c.crawl.strategy = v.to_string();
    }
    if let Some(v) = int("crawler.crawl_optimization.maximum_link_depth") {
        c.crawl.max_depth = (v as usize).clamp(1, 50);
    }
    if let Some(v) = flag("crawler.customization.parse_api_definitions") {
        c.crawl.api_definitions = v;
    }
    if let Some(v) = flag("crawler.customization.request_robots_txt") {
        c.crawl.robots = v;
    }
    if let Some(v) = flag("crawler.customization.request_sitemap") {
        c.crawl.sitemap = v;
    }
    if let Some(on) = flag("crawler.customization.customize_user_agent") {
        c.crawl.user_agent = get_path(tree, "crawler.customization.user_agent")
            .and_then(Value::as_str)
            .filter(|_| on)
            .unwrap_or_default()
            .to_string();
    }
    if let Some(v) = flag("crawler.customization.allow_out_of_scope_resources") {
        c.crawl.other_hosts = v;
    }
    if let Some(v) = flag("crawler.customization.allow_all_pointer_cursor_elements") {
        c.crawl.pointer_elements = v;
    }
    if let Some(v) = int("crawler.customization.maximum_speculative_links") {
        c.crawl.hidden_links = v as usize;
    }
    if flag("crawler.customization.request_speculative") == Some(false) {
        c.crawl.hidden_links = 0;
    }
    if let Some(v) = flag("crawler.customization.submit_forms") {
        c.crawl.submit_forms = v;
    }
    if let Some(v) = flag("crawler.login_functions.attempt_to_self_register_a_user") {
        c.crawl.self_register = v;
    }
    if let Some(v) = flag("crawler.login_functions.trigger_login_failures") {
        c.crawl.login_failures = v;
    }
    for t in &crate::scan_config::INSERTION_TYPES {
        if let Some(on) = flag(&format!("scanner.insertion_point_types.{}", t.burp)) {
            if on {
                c.disabled_insertion.remove(t.key);
            } else {
                c.disabled_insertion.insert(t.key.to_string());
            }
        }
    }
    if let Some(on) = flag("scanner.misc_insertion_point_options.use_nested_insertion_points") {
        if on {
            c.disabled_insertion.remove(crate::scan_config::NESTED_KEY);
        } else {
            c.disabled_insertion
                .insert(crate::scan_config::NESTED_KEY.to_string());
        }
    }
    if let Some(v) =
        int("scanner.misc_insertion_point_options.max_insertion_points_per_base_request")
    {
        c.max_points = (v as usize).clamp(1, crate::scan_config::MAX_POINTS_CEILING);
    }
    if let Some(on) =
        flag("scanner.misc_insertion_point_options.create_insertion_points_for_all_array_elements")
    {
        c.all_array_elements = on;
    }
    if let Some(o) = get_path(tree, "scanner.audit_project_option_overrides") {
        c.audit_timeouts = crate::scan_config::TimeoutOverrides::from_tree(o);
    }
    if let Some(o) = get_path(tree, "crawler.crawl_project_option_overrides") {
        c.crawl.timeouts = crate::scan_config::TimeoutOverrides::from_tree(o);
    }
    if let Some(o) = get_path(tree, "scanner.error_handling") {
        c.audit_errors = c.audit_errors.from_tree(o);
    }
    if let Some(o) = get_path(tree, "crawler.error_handling") {
        c.crawl.errors = c.crawl.errors.from_tree(o);
    }
    if let Some(v) = flag("scanner.audit_optimization.maintain_session") {
        c.maintain_session = v;
    }
    if let Some(v) = int("scanner.audit_optimization.maximum_crawl_and_audit_time") {
        c.max_task_minutes = v;
    }
    if let Some(o) = get_path(tree, "scanner.audit_optimization") {
        c.audit_optimization = c.audit_optimization.from_tree(o);
    }
    if let Some(o) = get_path(tree, "scanner.modifying_parameter_locations") {
        c.param_moves = c.param_moves.from_tree(o);
    }
    if let Some(o) = get_path(tree, "scanner.frequently_occurring_insertion_points") {
        c.frequent_points = c.frequent_points.from_tree(o);
    }
    if let Some(ignored) = get_path(tree, "scanner.ignored_insertion_points") {
        c.set_ignored_tree(ignored);
    }
    if let Some(on) = flag("scanner.javascript_analysis.use_static_analysis") {
        c.static_js = on;
    }
    if let Some(v) = int("scanner.javascript_analysis.max_static_time_per_item") {
        c.static_js_seconds = v.min(crate::scan_config::MAX_STATIC_JS_SECONDS);
    }
    if let Some(on) = flag("scanner.javascript_analysis.use_dynamic_analysis") {
        c.dynamic_js.on = on;
    }
    if let Some(v) = int("scanner.javascript_analysis.max_dynamic_time_per_item") {
        c.dynamic_js.seconds = v.min(crate::scan_config::MAX_STATIC_JS_SECONDS);
    }
    c.issues = IssueFilter::from_tree(tree);
    let pick = |p: &str, names: &[&str; 3]| {
        get_path(tree, p)
            .and_then(Value::as_str)
            .and_then(|s| names.iter().position(|n| *n == s))
            .map(|i| i as u8)
    };
    Applied {
        config: c,
        speed: pick(
            "scanner.audit_optimization.scan_speed",
            &crate::scan_config::SPEEDS,
        )
        .unwrap_or(1),
        accuracy: pick(
            "scanner.audit_optimization.scan_accuracy",
            &crate::scan_config::ACCURACIES,
        )
        .unwrap_or(1),
    }
}

/// Load `configs` in order onto the current settings, as Burp's launcher
/// does (see the module comment).
pub fn apply(
    configs: &[&LibraryConfig],
    current: &crate::scan_config::ScanConfig,
    speed: u8,
    accuracy: u8,
) -> Applied {
    let mut tree = crate::scan_config::config_to_tree(current, speed, accuracy);
    for c in configs {
        overlay(&mut tree, &c.tree);
    }
    tree_to_config(&tree, current)
}

/// What `configs` set that WebProbe does not apply, one line per setting:
/// keys outside [`APPLIED`], values WebProbe has no engine for, detection
/// method choices, and selected issue types no WebProbe check reports.
/// Keys WebProbe has no setting for because it always behaves one way:
/// (key, the value that matches, what WebProbe does). A config with that
/// value needs nothing applied; any other value is reported.
/// The crawl strategies WebProbe applies (see `CrawlLimits::strategy`).
const CRAWL_STRATEGIES_APPLIED: [&str; 5] = [
    "fastest",
    "faster",
    "normal",
    "more complete",
    "most complete",
];

const FIXED: &[(&str, bool, &str)] = &[
    (
        "crawler.crawl_optimization.crawl_using_provided_logins_only",
        true,
        "crawls with the provided logins only; it signs up for an account only when none is given",
    ),
    (
        "scanner.issues_reported.store_issues_within_queue_items",
        false,
        "keeps issues in the project's issue list, not on the task's queue items",
    ),
];

pub fn not_applied(configs: &[&LibraryConfig]) -> Vec<String> {
    not_applied_impl(configs, false, &[])
}

/// [`not_applied`] for an options import, where `scope_from_options`
/// applies `target.scope` itself and writes its own precise note when a
/// rule cannot be read, so the generic line is wrong for these keys
/// (#855). Library scan configs never apply it, so they keep the line.
pub fn not_applied_options_import(configs: &[&LibraryConfig]) -> Vec<String> {
    not_applied_impl(configs, true, &[])
}

/// [`not_applied_options_import`] for the desktop's "Load project
/// options", which also runs the message-handling pass and applies the
/// view settings.
pub fn not_applied_desktop_import(configs: &[&LibraryConfig]) -> Vec<String> {
    // Everything a `--config-file` applies but the client certificates,
    // which Load leaves alone.
    let applied: Vec<String> = config_file_applied(false, true, true)
        .into_iter()
        .filter(|k| !k.starts_with("ssl.client_certificates."))
        .collect();
    not_applied_impl(configs, true, &applied)
}

/// The project-option keys every `--config-file` applies through
/// `burp_config`. Exact keys where the reader ignores a key it does not
/// know without a note, so such a key is still listed as not applied.
const CONFIG_FILE_APPLIED: &[&str] = &[
    "connections.out_of_scope_requests.",
    "connections.platform_authentication.credentials",
    "connections.platform_authentication.do_platform_authentication",
    "connections.platform_authentication.prompt_on_authentication_failure",
    "connections.timeouts.connect_timeout",
    "connections.timeouts.domain_name_resolution_timeout",
    "connections.timeouts.failed_domain_name_resolution_timeout",
    "connections.timeouts.normal_timeout",
    "connections.timeouts.open_ended_response_timeout",
    "dns.hostname_resolution",
    "http.redirections.understand_3xx_status_code",
    "http.redirections.understand_any_status_code_with_location_header",
    "http.redirections.understand_javascript_driven",
    "http.redirections.understand_meta_refresh_tag",
    "http.redirections.understand_refresh_header",
    "ssl.client_certificates.certificates",
    "ssl.negotiation.allow_unsafe_renegotiation",
    "ssl.negotiation.disable_ssl_session_resume",
    "ssl.negotiation.enabled_ciphers",
    "ssl.negotiation.enabled_protocols",
    "ssl.negotiation.enforce_upstream_trust",
    "ssl.negotiation.tls_negotiation_behavior",
];

/// The tools `misc.logging` names a file for.
const LOGGING_TOOLS: &[&str] = &[
    "all_tools",
    "proxy",
    "repeater",
    "intruder",
    "scanner",
    "sequencer",
    "extender",
    "burp_ai",
];

/// And those the message-handling pass of a `--config-file` applies as well
/// (`burp_config::apply_proxy_message_options`, which notes a key it
/// cannot use).
const HEADLESS_APPLIED: &[&str] = &[
    "http.streaming_responses.",
    "sessions.cookie_jar.",
    "sessions.macros.macros",
    "sessions.session_handling_rules.",
    // `tool_settings::apply_options`.
    "http.status_100_responses.",
    "misc.collaborator_server.poll_over_unencrypted_http",
    "misc.collaborator_server.polling_location",
    "misc.collaborator_server.type",
    "misc.embedded_browser.allow_running_without_sandbox",
    "misc.embedded_browser.disable_gpu",
    "misc.new_tasks_paused",
];

/// And the view settings only the desktop app has
/// (`tools::apply_view_options`). The Logger's keys are exact, since its
/// reader drops a key it does not know without a note.
const DESKTOP_APPLIED: &[&str] = &[
    "logger.capture_filter.capture_enabled",
    "logger.capture_filter.by_mime_type.",
    "logger.capture_filter.by_status_code.",
    "logger.capture_filter.by_request_type.",
    "logger.capture_filter.by_tool.",
    "logger.capture_filter.by_search.",
    "logger.capture_filter.capture_memory_limit_mb",
    "logger.capture_filter.limit_request_response_size.",
    "sequencer.",
    "target.filter.",
    "repeater.",
];

/// What a `--config-file` run applied, for [`not_applied_config_file`]:
/// `connections` when a file's own upstream or SOCKS proxy was used
/// (`burp_config::apply_project_connections` returned true), `headless`
/// when `burp_config::apply_proxy_message_options` ran as well (the
/// headless binary and the desktop app both run it), `desktop` for the
/// desktop app's view settings.
pub fn config_file_applied(connections: bool, headless: bool, desktop: bool) -> Vec<String> {
    let mut out: Vec<String> = CONFIG_FILE_APPLIED.iter().map(|s| s.to_string()).collect();
    for direction in ["requests", "responses"] {
        for tool in LOGGING_TOOLS {
            out.push(format!("misc.logging.{direction}.{tool}"));
        }
    }
    if connections {
        out.push("connections.socks_proxy.".into());
        out.push("connections.upstream_proxy.".into());
    }
    if headless {
        out.extend(HEADLESS_APPLIED.iter().map(|s| s.to_string()));
    }
    if desktop {
        out.extend(DESKTOP_APPLIED.iter().map(|s| s.to_string()));
    }
    out
}

/// [`not_applied_options_import`] for a `--config-file`: the sections in
/// `applied` (path prefixes without `project_options.`) are left out,
/// because the caller applied them.
pub fn not_applied_config_file(configs: &[&LibraryConfig], applied: &[String]) -> Vec<String> {
    not_applied_impl(configs, true, applied)
}

fn not_applied_impl(
    configs: &[&LibraryConfig],
    scope_applied: bool,
    applied: &[String],
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut add = |s: String| {
        if !out.contains(&s) {
            out.push(s);
        }
    };
    for c in configs {
        for p in c.setting_paths() {
            let stripped = p.strip_prefix("project_options.").unwrap_or(&p);
            // The HTTP options are applied by `burp_config`, at the top
            // level or under `project_options`. On an options import so is
            // target.scope: `scope_from_options` applies it and writes its
            // own precise note when a rule cannot be read (#855).
            // crawl_strategy: "fastest" has its own behaviour and "faster" /
            // "normal" crawl as the default does; the "more complete" ones
            // are reported.
            let strategy_applied = p == "crawler.crawl_optimization.crawl_strategy"
                && get_path(&c.tree, &p)
                    .and_then(Value::as_str)
                    .is_some_and(|v| CRAWL_STRATEGIES_APPLIED.contains(&v));
            let applied_elsewhere = strategy_applied
                || applied.iter().any(|a| stripped.starts_with(a.as_str()))
                || matches!(
                    stripped,
                    "http.http2.enable_http2" | "http.http1.enable_keep_alive"
                )
                // The default resource pool is applied by `resource_pool`
                // (it names an unknown key itself), and so is every custom
                // pool with a name: a task can be assigned to it.
                || stripped.starts_with("resource_pools.default_resource_pool.")
                || stripped == "resource_pools.custom_resource_pools"
                    && get_path(&c.tree, &p)
                        .and_then(Value::as_array)
                        .is_some_and(|pools| {
                            pools
                                .iter()
                                .all(|p| p.get("name").is_some_and(Value::is_string))
                        })
                || scope_applied
                    && (stripped == "target.scope" || stripped.starts_with("target.scope."));
            // Keys whose value is what WebProbe always does.
            let fixed = FIXED
                .iter()
                .find(|(k, _, _)| *k == p.as_str())
                .map(|(_, v, how)| {
                    (
                        get_path(&c.tree, &p).and_then(Value::as_bool) == Some(*v),
                        how,
                    )
                });
            match fixed {
                Some((true, _)) => {}
                Some((false, how)) => add(format!("{p} (not applied: WebProbe always {how})")),
                None if !applied_elsewhere && !APPLIED.contains(&p.as_str()) => {
                    add(format!("{p} (not applied by WebProbe)"));
                }
                None => {}
            }
        }
        for (p, names) in [
            (
                "scanner.audit_optimization.scan_speed",
                &crate::scan_config::SPEEDS,
            ),
            (
                "scanner.audit_optimization.scan_accuracy",
                &crate::scan_config::ACCURACIES,
            ),
        ] {
            if let Some(v) = get_path(&c.tree, p).and_then(Value::as_str)
                && !names.contains(&v)
            {
                add(format!(
                    "{p} = {v:?} (unknown value, not applied by WebProbe)"
                ));
            }
        }
        // Detection methods are applied for the checks that are one method
        // of a type (CHECK_METHODS); a method turned off for a type with
        // no such check is listed.
        if let Some(f) = IssueFilter::from_tree(&c.tree) {
            for (id, m) in &f.methods_off {
                if !webprobe_support::scan_filter::method_has_check(*id, m) {
                    add(format!(
                        "scanner.issues_reported.selected_issues: detection method \"{m}\" of {} (not applied by WebProbe: no check of its own)",
                        issue_type_name(*id).unwrap_or("an unknown type")
                    ));
                }
            }
        }
        if let Some(f) = IssueFilter::from_tree(&c.tree) {
            let missing = filter_unsupported_selection(&f);
            if !missing.is_empty() {
                let names: Vec<String> = missing
                    .iter()
                    .map(|id| {
                        issue_type_name(*id)
                            .map_or(format!("0x{id:08x}"), |n| format!("{n} (0x{id:08x})"))
                    })
                    .collect();
                add(format!(
                    "selected issue types WebProbe has no check for (kept, not applied): {}",
                    names.join(", ")
                ));
            }
        }
    }
    out
}

/// Burp's name for issue type `id` (the KnowledgeBase names WebProbe knows).
pub fn issue_type_name(id: u32) -> Option<&'static str> {
    webprobe_support::issues::KB_ISSUE_TYPES
        .iter()
        .find(|(_, t)| *t as u32 == id)
        .map(|(n, _)| *n)
}

// ---------------------------------------------------------------- user library and saving

/// Where WebProbe keeps the user's own library entries (one Burp JSON file
/// per configuration): `<data dir>/scan-configs`.
pub fn user_dir() -> std::path::PathBuf {
    webprobe_support::paths::Lookup::process()
        .data_dir()
        .join("scan-configs")
}

/// The user's entries in `dir` (none when the directory does not exist).
pub fn load_dir(dir: &Path) -> LoadReport {
    let mut rep = LoadReport::default();
    if !dir.is_dir() {
        return rep;
    }
    match dir_json_files(dir) {
        Ok(files) => {
            for (name, bytes) in files {
                match parse_config(&name, &bytes, false) {
                    Ok(c) => rep.configs.push(c),
                    Err(e) => rep.errors.push(e.to_string()),
                }
            }
        }
        Err(e) => rep.errors.push(e.to_string()),
    }
    rep.configs.sort_by_key(|a| a.name.to_lowercase());
    rep
}

/// Write `cfg` into `dir` (atomically: temporary file, then rename).
pub fn save_to_dir(dir: &Path, cfg: &LibraryConfig) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let path = dir.join(file_name_for(&cfg.name));
    webprobe_support::files::write_atomic(&path, cfg.to_burp_json().as_bytes())
}

/// Write `cfg`, until now called `old`, into `dir`. The old file goes only
/// when the new one is there, so a write that fails loses nothing (#1874).
pub fn rename_in_dir(dir: &Path, old: &str, cfg: &LibraryConfig) -> std::io::Result<()> {
    let (from, to) = (file_name_for(old), file_name_for(&cfg.name));
    if from != to && from.to_lowercase() == to.to_lowercase() {
        // One file where the case of a name does not count: deleting the old
        // name would take the new one with it.
        match webprobe_support::files::replace(&dir.join(&from), &dir.join(&to)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
            _ => return save_to_dir(dir, cfg),
        }
    }
    save_to_dir(dir, cfg)?;
    if from == to {
        return Ok(());
    }
    delete_from_dir(dir, old)
}

/// Remove entry `name` from `dir` (no error when it is already gone).
pub fn delete_from_dir(dir: &Path, name: &str) -> std::io::Result<()> {
    match webprobe_support::files::remove(&dir.join(file_name_for(name))) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        r => r,
    }
}

/// Write edited settings back into a library entry's tree, keeping it
/// partial as Burp's are: an applied setting is written when the entry
/// already had it or when the editor changed it from `start` (the
/// settings the editor opened with). Unknown keys stay untouched, and
/// selected issues keep their detection methods.
pub fn with_settings(entry: &Value, edited: &Value, start: &Value) -> Value {
    let mut out = if entry.is_object() {
        entry.clone()
    } else {
        Value::Object(Map::new())
    };
    for p in APPLIED {
        let Some(new) = get_path(edited, p) else {
            continue;
        };
        if get_path(entry, p).is_none() && get_path(start, p) == Some(new) {
            continue;
        }
        let mut value = new.clone();
        if *p == "scanner.issues_reported.selected_issues"
            && let (Value::Array(items), Some(Value::Array(old))) = (&mut value, get_path(entry, p))
        {
            for it in items.iter_mut() {
                let id = parse_type_index(it.get("type_index"));
                if let Some(prev) = old
                    .iter()
                    .find(|o| parse_type_index(o.get("type_index")) == id)
                    && let (Some(m), Value::Object(obj)) = (prev.get("detection_methods"), &mut *it)
                {
                    obj.insert("detection_methods".into(), m.clone());
                }
            }
        }
        set_path(&mut out, p, value);
    }
    out
}

fn set_path(tree: &mut Value, path: &str, value: Value) {
    let mut cur = tree;
    let parts: Vec<&str> = path.split('.').collect();
    for (i, k) in parts.iter().enumerate() {
        if !cur.is_object() {
            *cur = Value::Object(Map::new());
        }
        let Value::Object(m) = cur else { return };
        if i + 1 == parts.len() {
            m.insert(k.to_string(), value);
            return;
        }
        cur = m
            .entry(k.to_string())
            .or_insert_with(|| Value::Object(Map::new()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(name: &str, json: &str) -> LibraryConfig {
        parse_config(name, json.as_bytes(), false).unwrap()
    }

    /// #1874: renaming never leaves the library without the configuration.
    #[test]
    fn a_rename_writes_the_new_file_before_the_old_one_goes() {
        let dir = (0..)
            .map(|n| std::env::temp_dir().join(format!("wp-lib-rename-{}-{n}", std::process::id())))
            .find(|dir| std::fs::create_dir(dir).is_ok())
            .unwrap();
        let names = || {
            let mut names: Vec<String> = std::fs::read_dir(&dir)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            names
        };
        let tree = "{\"crawler\":{}}";
        save_to_dir(&dir, &cfg("old", tree)).unwrap();
        rename_in_dir(&dir, "old", &cfg("new", tree)).unwrap();
        assert_eq!(names(), ["new.json"]);
        // Case alone, and names that give one file, keep that file.
        rename_in_dir(&dir, "new", &cfg("New", tree)).unwrap();
        assert_eq!(names(), ["New.json"]);
        save_to_dir(&dir, &cfg("a/b", tree)).unwrap();
        rename_in_dir(&dir, "a/b", &cfg("a:b", tree)).unwrap();
        assert_eq!(names(), ["New.json", "a_b.json"]);
        // The new name cannot be written: the old file stays.
        std::fs::create_dir(dir.join("taken.json")).unwrap();
        assert!(rename_in_dir(&dir, "New", &cfg("taken", tree)).is_err());
        assert!(dir.join("New.json").is_file());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The CI/CD configuration's 10-second audit and crawl timeouts are
    /// applied, -1 keeps the project's, and the tree written back carries
    /// them in Burp's form.
    #[test]
    fn project_option_overrides_are_applied_and_written_back() {
        let tree = serde_json::json!({
            "scanner": {"audit_project_option_overrides": {"connect_timeout": 10, "normal_timeout": 10}},
            "crawler": {"crawl_project_option_overrides": {"connect_timeout": 10, "normal_timeout": -1}},
        });
        let got = tree_to_config(&tree, &crate::scan_config::ScanConfig::default()).config;
        let ten = crate::scan_config::TimeoutOverrides {
            connect_secs: Some(10),
            normal_secs: Some(10),
        };
        assert_eq!(got.audit_timeouts, ten);
        assert_eq!(got.crawl.timeouts.connect_secs, Some(10));
        assert_eq!(got.crawl.timeouts.normal_secs, None);
        let back = crate::scan_config::config_to_tree(&got, 1, 1);
        assert_eq!(
            back.pointer("/crawler/crawl_project_option_overrides/normal_timeout"),
            Some(&serde_json::json!(-1))
        );
        assert_eq!(
            back.pointer("/scanner/audit_project_option_overrides/connect_timeout"),
            Some(&serde_json::json!(10))
        );
        // A scan's sends use them on its thread.
        let _g = got.audit_timeouts.enter();
        let task = crate::net::SendContext::capture().task_timeouts;
        assert_eq!(webprobe_support::dns::connect_timeout_ms_for(task), 10_000);
        assert_eq!(webprobe_support::dns::read_timeout_ms_for(task), 10_000);
    }

    /// `scanner.error_handling` and `crawler.error_handling` are applied,
    /// written back and not reported as ignored.
    /// Burp's "Add requested item to site map" built-in, as shipped: every
    /// key is applied (its suite scope sets the live task's URL scope).
    #[test]
    fn the_add_requested_item_builtin_is_fully_applied() {
        let c = cfg(
            "Add requested item to site map",
            r#"{"crawler":{"live_passive_crawl":{"add_links":false,"add_form_submissions":false,"add_all_urls":false,"add_item_itself":true,"add_same_domain":false,"add_urls_in_scope":false,"custom_scope":{"advanced_mode":false,"exclude":[],"include":[]},"scope_type":"suite"}}}"#,
        );
        assert!(not_applied(&[&c]).is_empty(), "{:?}", not_applied(&[&c]));
        let excluding = cfg(
            "x",
            r#"{"crawler":{"live_passive_crawl":{"custom_scope":{"advanced_mode":true,"exclude":[{"enabled":true,"prefix":"https://a.test/"}],"include":[]},"scope_type":"custom"}}}"#,
        );
        assert!(
            not_applied(&[&excluding]).is_empty(),
            "{:?}",
            not_applied(&[&excluding])
        );
    }

    /// `crawler.live_passive_crawl.scope_type` / `custom_scope`: suite
    /// scope, or the rules of a scope of its own, simple or advanced.
    #[test]
    fn live_crawl_scope_reads_burps_scope_type() {
        use crate::burp_config::live_crawl_scope;
        use crate::net::LiveUrlScope;
        use serde_json::json;
        let read = |crawl: Value| {
            let mut notes = Vec::new();
            (live_crawl_scope(&crawl, &mut notes), notes)
        };
        let suite = json!({"scope_type": "suite", "custom_scope": {"include": []}});
        assert_eq!(read(suite), (Some(LiveUrlScope::Suite), Vec::new()));
        let custom =
            |scope: Value| match read(json!({"scope_type": "custom", "custom_scope": scope})) {
                (Some(LiveUrlScope::Own(scope)), notes) if notes.is_empty() => scope,
                other => panic!("{other:?}"),
            };
        let simple = custom(json!({
            "advanced_mode": false,
            "include": [{"enabled": true, "prefix": "https://h.test/"},
                        {"enabled": false, "prefix": "https://b.test/"}],
            "exclude": [{"enabled": true, "prefix": "https://h.test/logout"}]}));
        assert!(simple.in_scope("https://h.test/a"));
        assert!(!simple.in_scope("https://h.test/logout"));
        assert!(!simple.in_scope("https://b.test/"));
        let advanced = custom(json!({
            "advanced_mode": true,
            "include": [{"enabled": true, "protocol": "https", "host": "^h\\.test$", "port": "^443$", "file": "^/api"}],
            "exclude": []}));
        assert!(advanced.in_scope("https://h.test/api/1"));
        assert!(!advanced.in_scope("https://h.test/a"));
        assert_eq!(read(json!({"add_links": true})).0, None);
        let (scope, notes) = read(json!({"scope_type": "custom", "custom_scope": 7}));
        assert_eq!(scope, None);
        assert!(notes[0].starts_with("custom_scope"), "{notes:?}");
    }

    #[test]
    fn keys_holding_what_webprobe_always_does_are_not_reported() {
        let same = cfg(
            "same",
            r#"{"crawler":{"crawl_optimization":{"crawl_using_provided_logins_only":true}},"scanner":{"issues_reported":{"store_issues_within_queue_items":false}}}"#,
        );
        assert!(
            not_applied(&[&same]).is_empty(),
            "{:?}",
            not_applied(&[&same])
        );
        let other = cfg(
            "other",
            r#"{"crawler":{"crawl_optimization":{"crawl_using_provided_logins_only":false}}}"#,
        );
        let notes = not_applied(&[&other]);
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains("only when none is given"), "{notes:?}");
    }

    #[test]
    fn forms_and_other_hosts_are_applied_written_back_and_saved() {
        let text = r#"{"crawler":{"customization":{"submit_forms":false,"request_speculative":true,"maximum_speculative_links":40,"allow_out_of_scope_resources":true,"allow_all_pointer_cursor_elements":true},"login_functions":{"trigger_login_failures":false}}}"#;
        let c = cfg("careful", text);
        assert!(not_applied(&[&c]).is_empty(), "{:?}", not_applied(&[&c]));
        let tree: Value = serde_json::from_str(text).unwrap();
        let normal = crate::scan_config::ScanConfig::default();
        assert!(normal.crawl.submit_forms);
        let got = tree_to_config(&tree, &normal).config;
        assert!(!got.crawl.submit_forms);
        assert_eq!(
            crate::scan_config::config_to_tree(&got, 0, 1)
                .pointer("/crawler/customization/submit_forms"),
            Some(&serde_json::json!(false))
        );
        let mut saved = crate::scan_config::ProjectScanner::default();
        got.save_into(&mut saved);
        assert_eq!(saved.crawl_submit_forms, Some(false));
        assert!(!normal.crawl.other_hosts);
        assert_eq!(saved.crawl_other_hosts, Some(true));
        assert!(normal.crawl.login_failures);
        assert_eq!(saved.crawl_login_failures, Some(false));
        assert_eq!(normal.crawl.hidden_links, 1000);
        assert_eq!(saved.crawl_hidden_links, Some(40));
        let off = r#"{"crawler":{"customization":{"request_speculative":false}}}"#;
        let off = tree_to_config(&serde_json::from_str(off).unwrap(), &normal);
        assert_eq!(off.config.crawl.hidden_links, 0);
        assert!(!normal.crawl.pointer_elements);
        assert_eq!(saved.crawl_pointer_elements, Some(true));
    }

    #[test]
    fn a_user_agent_is_applied_when_it_is_switched_on() {
        let read = |on: bool| {
            let tree = serde_json::json!({"crawler": {"customization": {
                "customize_user_agent": on, "user_agent": "Acme test"
            }}});
            let c = cfg("agent", &tree.to_string());
            assert!(not_applied(&[&c]).is_empty(), "{:?}", not_applied(&[&c]));
            tree_to_config(&tree, &crate::scan_config::ScanConfig::default()).config
        };
        assert_eq!(read(false).crawl.user_agent, "");
        let got = read(true);
        assert_eq!(got.crawl.user_agent, "Acme test");
        let back = crate::scan_config::config_to_tree(&got, 0, 1);
        assert_eq!(
            tree_to_config(&back, &got).config.crawl.user_agent,
            "Acme test"
        );
        let mut saved = crate::scan_config::ProjectScanner::default();
        got.save_into(&mut saved);
        assert_eq!(saved.crawl_user_agent.as_deref(), Some("Acme test"));
    }

    #[test]
    fn the_crawl_and_audit_time_limit_is_applied_and_written_back() {
        let text = r#"{"scanner":{"audit_optimization":{"maximum_crawl_and_audit_time":15,"scan_speed":"fast"}}}"#;
        let c = cfg("lightweight", text);
        assert!(not_applied(&[&c]).is_empty(), "{:?}", not_applied(&[&c]));
        let tree: Value = serde_json::from_str(text).unwrap();
        let got = tree_to_config(&tree, &crate::scan_config::ScanConfig::default()).config;
        assert_eq!(got.max_task_minutes, 15);
        let back = crate::scan_config::config_to_tree(&got, 0, 1);
        assert_eq!(
            back.pointer("/scanner/audit_optimization/maximum_crawl_and_audit_time"),
            Some(&serde_json::json!(15))
        );
        assert_eq!(
            crate::scan_config::ScanConfig::default().max_task_minutes,
            0
        );
        let off: Value = serde_json::from_str(
            r#"{"scanner":{"audit_optimization":{"maintain_session":false}}}"#,
        )
        .unwrap();
        let got = tree_to_config(&off, &crate::scan_config::ScanConfig::default()).config;
        assert!(!got.maintain_session);
        assert!(crate::scan_config::ScanConfig::default().maintain_session);
        assert_eq!(
            crate::scan_config::config_to_tree(&got, 0, 1)
                .pointer("/scanner/audit_optimization/maintain_session"),
            Some(&serde_json::json!(false))
        );
        let mut saved = crate::scan_config::ProjectScanner::default();
        got.save_into(&mut saved);
        assert_eq!(saved.maintain_session, Some(false));
    }

    #[test]
    fn parameter_moves_are_applied_and_written_back() {
        let text = r#"{"scanner":{"modifying_parameter_locations":{"body_to_cookie":false,"body_to_url":false,"cookie_to_body":false,"cookie_to_url":true,"url_to_body":true,"url_to_cookie":false}}}"#;
        let c = cfg("moves", text);
        assert!(not_applied(&[&c]).is_empty(), "{:?}", not_applied(&[&c]));
        let tree: Value = serde_json::from_str(text).unwrap();
        let got = tree_to_config(&tree, &crate::scan_config::ScanConfig::default()).config;
        assert!(got.param_moves.url_to_body && got.param_moves.cookie_to_url);
        assert!(!got.param_moves.body_to_url && !got.param_moves.url_to_cookie);
        let back = crate::scan_config::config_to_tree(&got, 1, 1);
        assert_eq!(
            back.pointer("/scanner/modifying_parameter_locations"),
            tree.pointer("/scanner/modifying_parameter_locations")
        );
    }

    #[test]
    fn error_handling_is_applied_and_written_back() {
        let text = r#"{"scanner":{"error_handling":{"consecutive_audit_check_failures_to_skip_insertion_point":4,"consecutive_insertion_point_failures_to_fail_audit_item":3,"number_of_follow_up_passes":0,"pause_task_failed_audit_item_count":10,"pause_task_failed_audit_item_percentage":20}},"crawler":{"error_handling":{"number_of_follow_up_passes":2,"pause_task_requests_timed_out_count":0,"pause_task_requests_timed_out_percentage":40}}}"#;
        let c = cfg("eh", text);
        assert!(not_applied(&[&c]).is_empty(), "{:?}", not_applied(&[&c]));
        let tree: Value = serde_json::from_str(text).unwrap();
        let got = tree_to_config(&tree, &crate::scan_config::ScanConfig::default()).config;
        assert_eq!(
            got.audit_errors,
            crate::scan_config::AuditErrorHandling {
                skip_point_after: 4,
                fail_item_after: 3,
                follow_up_passes: 0,
                pause_after_items: 10,
                pause_after_percent: 20,
            }
        );
        assert_eq!(
            got.crawl.errors,
            crate::scan_config::CrawlErrorHandling {
                follow_up_passes: 2,
                pause_after_requests: 0,
                pause_after_percent: 40,
            }
        );
        let back = crate::scan_config::config_to_tree(&got, 1, 1);
        assert_eq!(
            back.pointer("/scanner/error_handling"),
            tree.pointer("/scanner/error_handling")
        );
        assert_eq!(
            back.pointer("/crawler/error_handling"),
            tree.pointer("/crawler/error_handling")
        );
    }

    /// Burp 2026.11.3's two shapes of an individual selection. "Audit
    /// checks - all except time-based detection methods" lists 9 types to
    /// override and every other type stays on; "Audit checks - critical
    /// issues only" sets `scan_only_selected_issues` and lists the 14 it
    /// runs, so every other type is off.
    #[test]
    fn a_selection_without_scan_only_selected_overrides_listed_types_only() {
        let base = crate::scan_config::ScanConfig::default();
        let overrides: Value = serde_json::from_str(
            r#"{"scanner":{"issues_reported":{"select_individual_issues":true,"selected_issues":[
            {"type_index":"0x00100200","enabled":true,"detection_methods":[{"name":"Time delays","enabled":false}]},
            {"type_index":"0x00101000","enabled":false,"detection_methods":[]}
        ]}}}"#,
        )
        .unwrap();
        let got = tree_to_config(&overrides, &base).config;
        assert!(got.issue_allowed("SQL injection", true));
        assert!(!got.method_allowed("SQL injection", "Time delays"));
        assert!(got.issue_allowed("Cross-site scripting (reflected)", true));
        assert!(got.issue_allowed("Strict transport security not enforced", false));
        assert!(!got.issue_allowed("Unidentified code injection", true));
        // WebProbe's own checks (no Burp type) still run.
        assert!(got.issue_allowed("No such Burp issue type", true));
        // Written back and read again, the reading is kept.
        let back = crate::scan_config::config_to_tree(&got, 1, 1);
        assert_eq!(
            get_path(&back, "scanner.issues_reported.scan_only_selected_issues"),
            Some(&Value::Bool(false))
        );
        assert_eq!(tree_to_config(&back, &base).config.issues, got.issues);

        let only: Value = serde_json::from_str(
            r#"{"scanner":{"issues_reported":{"select_individual_issues":true,"scan_only_selected_issues":true,"selected_issues":[
            {"type_index":"0x00100200","enabled":true,"detection_methods":[]}
        ]}}}"#,
        )
        .unwrap();
        let got = tree_to_config(&only, &base).config;
        assert!(got.issue_allowed("SQL injection", true));
        assert!(!got.issue_allowed("Cross-site scripting (reflected)", true));
        assert!(!got.issue_allowed("Strict transport security not enforced", false));
        assert!(!got.issue_allowed("No such Burp issue type", true));
        let back = crate::scan_config::config_to_tree(&got, 1, 1);
        assert_eq!(tree_to_config(&back, &base).config.issues, got.issues);
    }

    #[test]
    fn dynamic_analysis_settings_are_applied_and_written_back() {
        let text = r#"{"scanner":{"javascript_analysis":{"use_dynamic_analysis":false,"max_dynamic_time_per_item":600}}}"#;
        let c = cfg("dj", text);
        assert!(not_applied(&[&c]).is_empty(), "{:?}", not_applied(&[&c]));
        let tree: Value = serde_json::from_str(text).unwrap();
        let got = tree_to_config(&tree, &crate::scan_config::ScanConfig::default()).config;
        assert_eq!(
            got.dynamic_js,
            crate::scan_config::DynamicJs {
                on: false,
                seconds: 600
            }
        );
        let back = crate::scan_config::config_to_tree(&got, 1, 1);
        assert_eq!(
            back.pointer("/scanner/javascript_analysis/use_dynamic_analysis"),
            Some(&serde_json::json!(false))
        );
    }

    /// "Audit coverage - maximum" turns every frequent-point type off.
    #[test]
    fn frequent_points_are_applied_and_written_back() {
        let text = r#"{"scanner":{"frequently_occurring_insertion_points":{"quick_scan_body_params":false,"quick_scan_cookies":false,"quick_scan_entire_body":false,"quick_scan_http_headers":false,"quick_scan_param_name":false,"quick_scan_url_params":false,"quick_scan_url_path_filename":false,"quick_scan_url_path_folders":false}}}"#;
        let c = cfg("fp", text);
        assert!(not_applied(&[&c]).is_empty(), "{:?}", not_applied(&[&c]));
        let tree: Value = serde_json::from_str(text).unwrap();
        let got = tree_to_config(&tree, &crate::scan_config::ScanConfig::default()).config;
        assert!(!got.frequent_points.cookies && !got.frequent_points.url_path_folders);
        let back = crate::scan_config::config_to_tree(&got, 1, 1);
        assert_eq!(
            back.pointer("/scanner/frequently_occurring_insertion_points"),
            tree.pointer("/scanner/frequently_occurring_insertion_points")
        );
    }

    #[test]
    fn later_configs_win_per_key_and_lists_replace_whole() {
        let a = cfg(
            "a",
            r#"{"scanner":{"issues_reported":{"scan_type_passive":true,"scan_type_light_active":true,"selected_issues":[{"type_index":"0x00100200","enabled":true}]}}}"#,
        );
        let b = cfg(
            "b",
            r#"{"scanner":{"issues_reported":{"scan_type_light_active":false,"selected_issues":[]}},"crawler":{"crawl_limits":{"maximum_crawl_time":10}}}"#,
        );
        let both = combine(None, &[&a, &b]);
        assert_eq!(
            get_path(&both, "scanner.issues_reported.scan_type_passive"),
            Some(&Value::Bool(true))
        );
        assert_eq!(
            get_path(&both, "scanner.issues_reported.scan_type_light_active"),
            Some(&Value::Bool(false))
        );
        assert_eq!(
            get_path(&both, "scanner.issues_reported.selected_issues"),
            Some(&Value::Array(vec![]))
        );
        let reversed = combine(None, &[&b, &a]);
        assert_eq!(
            get_path(&reversed, "scanner.issues_reported.scan_type_light_active"),
            Some(&Value::Bool(true))
        );
    }

    #[test]
    fn malformed_configs_are_rejected_and_unknown_keys_kept() {
        assert_eq!(
            parse_config("x", b"[1]", false).unwrap_err(),
            ConfigError::NotAnObject("x".into())
        );
        assert!(matches!(
            parse_config("x", b"{", false).unwrap_err(),
            ConfigError::NotJson { .. }
        ));
        assert!(
            parse_config(
                "x",
                br#"{"scanner":{"issues_reported":{"scan_type_passive":"yes"}}}"#,
                false
            )
            .is_err()
        );
        assert!(
            parse_config(
                "x",
                br#"{"scanner":{"issues_reported":{"selected_issues":[{"enabled":true}]}}}"#,
                false
            )
            .is_err()
        );
        assert!(parse_config("x", &vec![b' '; MAX_CONFIG_BYTES + 1], false).is_err());
        // #34: the refusals are typed and name the file, as they always did.
        let too_large = parse_config("big", &vec![b' '; MAX_CONFIG_BYTES + 1], false).unwrap_err();
        assert_eq!(
            too_large,
            ConfigError::TooLarge {
                name: "big".into(),
                limit: MAX_CONFIG_BYTES
            }
        );
        assert_eq!(
            too_large.to_string(),
            format!("big: larger than {MAX_CONFIG_BYTES} bytes")
        );
        let wrong = parse_config(
            "w",
            br#"{"crawler":{"crawl_limits":{"maximum_crawl_time":"x"}}}"#,
            false,
        )
        .unwrap_err();
        assert!(
            matches!(&wrong, ConfigError::WrongType { path, expected, .. } if path == "crawler.crawl_limits.maximum_crawl_time" && expected == "Int"),
            "{wrong:?}"
        );
        assert!(wrong.to_string().starts_with(
            "w: crawler.crawl_limits.maximum_crawl_time has the wrong type (expected Int)"
        ));
        let bad = parse_config(
            "b",
            br#"{"scanner":{"issues_reported":{"selected_issues":[{"enabled":true}]}}}"#,
            false,
        )
        .unwrap_err();
        assert_eq!(
            bad.to_string(),
            "b: selected_issues[0] has no valid type_index"
        );
        assert_eq!(
            parse_config("  ", b"{}", false).unwrap_err().to_string(),
            "a scan configuration needs a name"
        );
        assert_eq!(
            String::from(ConfigError::NoName),
            "a scan configuration needs a name"
        );
        let c = cfg(
            "x",
            r#"{"scanner":{"future_section":{"k":1}},"other":true}"#,
        );
        let back: Value = serde_json::from_str(&c.to_burp_json()).unwrap();
        assert_eq!(back, c.tree);
    }

    /// Optional real-application check. The Montoya API variable is unrelated.
    #[test]
    fn builtins_load_from_the_local_burp_install() {
        let mut sources = Vec::new();
        if let Some(path) = std::env::var_os("WEBPROBE_BURP_APP_JAR") {
            sources.push(("WEBPROBE_BURP_APP_JAR", BurpResources::Jar(path.into())));
        }
        if let Some(path) = std::env::var_os("WEBPROBE_BURP_BUILTINS") {
            sources.push(("WEBPROBE_BURP_BUILTINS", BurpResources::Dir(path.into())));
        }
        if sources.is_empty() {
            assert!(
                std::env::var_os("WEBPROBE_REQUIRE_BURP_APP").is_none(),
                "WEBPROBE_REQUIRE_BURP_APP requires WEBPROBE_BURP_APP_JAR or WEBPROBE_BURP_BUILTINS"
            );
            eprintln!("BURP_APP_SMOKE_NOT_RUN: no application resource configured");
            return;
        }
        for (label, source) in sources {
            let report = load_builtin(&source).unwrap_or_else(|e| panic!("{label}: {e}"));
            assert!(report.errors.is_empty(), "{label}: {:?}", report.errors);
            assert_eq!(
                report.configs.len(),
                29,
                "{label}: expected 29 application built-ins"
            );
            assert!(
                report
                    .configs
                    .iter()
                    .any(|c| c.name == "Audit checks - passive"),
                "{label}: passive configuration missing"
            );
            assert!(
                load_burp_defaults(&source).is_some_and(|d| get_path(
                    &d,
                    "crawler.crawl_limits.maximum_crawl_time"
                )
                .is_some()),
                "{label}: application preferences missing"
            );
            // Both shapes of an individual selection apply as Burp means
            // them: overrides only, or only the listed types.
            let applied = |name: &str| {
                let c = report
                    .configs
                    .iter()
                    .find(|c| c.name == name)
                    .unwrap_or_else(|| panic!("{label}: {name} missing"));
                tree_to_config(&c.tree, &crate::scan_config::ScanConfig::default()).config
            };
            let no_time = applied("Audit checks - all except time-based detection methods");
            assert!(no_time.issue_allowed("Cross-site scripting (reflected)", true));
            assert!(no_time.issue_allowed("SQL injection", true));
            assert!(!no_time.method_allowed("SQL injection", "Time delays"));
            let critical = applied("Audit checks - critical issues only");
            assert!(critical.issue_allowed("SQL injection", true));
            assert!(!critical.issue_allowed("Strict transport security not enforced", false));
            eprintln!("BURP_APP_SMOKE_EXECUTED: {label}");
        }
    }

    #[test]
    fn passive_only_allows_passive_types_only() {
        let c = cfg(
            "p",
            r#"{"scanner":{"issues_reported":{"scan_type_intrusive_active":false,"scan_type_light_active":false,"scan_type_medium_active":false,"scan_type_passive":true,"scan_type_javascript_analysis":false,"select_individual_issues":false,"selected_issues":[]}}}"#,
        );
        let f = IssueFilter::from_tree(&combine(None, &[&c])).unwrap();
        assert!(!webprobe_support::scan_filter::filter_allows(
            &f,
            "SQL injection",
            true
        ));
        assert!(!webprobe_support::scan_filter::filter_allows(
            &f,
            "Web cache poisoning",
            true
        ));
        assert!(filter_allows(
            &f,
            "Strict transport security not enforced",
            false
        ));
        assert!(!webprobe_support::scan_filter::filter_allows(
            &f,
            "Some WebProbe-only probe",
            true
        ));
        assert_eq!(
            IssueFilter::from_tree(&combine(None, &[])),
            None,
            "defaults allow everything"
        );
    }

    /// #855: an options import that applied target.scope must not also
    /// list its keys as not applied; a library scan config never applies
    /// them, so there the line stays.
    #[test]
    fn applied_scope_keys_are_not_listed_as_not_applied() {
        let scoped = cfg(
            "scoped",
            r#"{"project_options":{"target":{"scope":{"advanced_mode":true,"include":[{"enabled":true,"protocol":"http","host":"^example\\.com$","port":"^80$","file":"^/.*"}],"exclude":[]}}}}"#,
        );
        let na = not_applied_options_import(&[&scoped]);
        assert!(!na.iter().any(|l| l.contains("target.scope")), "{na:?}");
        let na = not_applied(&[&scoped]);
        assert!(
            na.iter().any(|l| l.contains("target.scope.include")),
            "library configs keep the truthful line: {na:?}"
        );
    }

    #[test]
    fn applying_overlays_onto_current_settings_and_lists_the_rest() {
        let mut cur = crate::scan_config::ScanConfig::default();
        cur.disabled_checks.insert("active.csrf".into());
        let crawl10 = cfg(
            "Crawl limit - 10 minutes",
            r#"{"crawler":{"crawl_limits":{"maximum_crawl_time":10,"maximum_request_count":0,"maximum_unique_locations":1500}}}"#,
        );
        let fast = cfg(
            "f",
            r#"{"scanner":{"audit_optimization":{"scan_speed":"fast","skip_ineffective_checks":true},"insertion_point_types":{"insert_http_headers":false}},"crawler":{"crawl_optimization":{"crawl_strategy":"fastest"}}}"#,
        );
        let a = apply(&[&crawl10, &fast], &cur, 1, 1);
        assert_eq!(
            (a.config.crawl.max_minutes, a.speed, a.accuracy),
            (10, 0, 1)
        );
        // S-04: Burp's static analysis switch and time per item apply, and
        // a configuration without them leaves the current values alone.
        assert_eq!(
            (a.config.static_js, a.config.static_js_seconds),
            (false, 30)
        );
        let maximum = cfg(
            "m",
            r#"{"scanner":{"javascript_analysis":{"use_static_analysis":true,"max_static_time_per_item":600}}}"#,
        );
        let m = apply(&[&maximum], &cur, 1, 1);
        assert_eq!(
            (m.config.static_js, m.config.static_js_seconds),
            (true, 600)
        );
        assert!(not_applied(&[&maximum]).is_empty());
        let kept = apply(&[&fast], &m.config, 1, 1).config;
        assert_eq!((kept.static_js, kept.static_js_seconds), (true, 600));
        assert!(!a.config.insertion_enabled("header") && a.config.insertion_enabled("url"));
        assert!(
            !a.config.check_enabled("active.csrf"),
            "WebProbe-only settings survive"
        );
        assert_eq!(a.config.issues, None);
        let na = not_applied(&[&crawl10, &fast]);
        assert_eq!(a.config.crawl.strategy, "fastest");
        assert!(
            !na.iter()
                .any(|l| l.starts_with("crawler.crawl_optimization.crawl_strategy")),
            "{na:?}"
        );
        let complete = cfg(
            "c",
            r#"{"crawler":{"crawl_optimization":{"crawl_strategy":"most complete"}}}"#,
        );
        assert!(not_applied(&[&complete]).is_empty());
        let unknown = cfg(
            "u",
            r#"{"crawler":{"crawl_optimization":{"crawl_strategy":"exhaustive"}}}"#,
        );
        assert!(
            not_applied(&[&unknown])
                .iter()
                .any(|l| l.starts_with("crawler.crawl_optimization.crawl_strategy")),
            "an unknown strategy is reported"
        );
        // Applied since the audit optimization switches are.
        assert!(
            !na.iter()
                .any(|l| l.starts_with("scanner.audit_optimization.skip_ineffective_checks"))
        );
        assert!(a.config.audit_optimization.skip_ineffective_checks);
        assert!(!na.iter().any(|l| l.contains("maximum_crawl_time")));
        // Round trip: the current settings as a tree decode to themselves.
        let back = tree_to_config(
            &crate::scan_config::config_to_tree(&a.config, a.speed, a.accuracy),
            &a.config,
        );
        assert_eq!(back, a);
    }

    #[test]
    fn saving_edits_keeps_entries_partial_and_unknown_keys() {
        let entry = cfg(
            "Crawl limit - 10 minutes",
            r#"{"description":{"uuid":"x"},"crawler":{"crawl_limits":{"maximum_crawl_time":10},"future":1}}"#,
        );
        let cur = crate::scan_config::ScanConfig::default();
        let start_cfg = apply(&[&entry], &cur, 1, 1);
        let start = crate::scan_config::config_to_tree(&start_cfg.config, 1, 1);
        let mut edited_cfg = start_cfg.config.clone();
        edited_cfg.crawl.max_minutes = 20;
        edited_cfg.disabled_insertion.insert("header".into());
        let out = with_settings(
            &entry.tree,
            &crate::scan_config::config_to_tree(&edited_cfg, 1, 1),
            &start,
        );
        assert_eq!(
            get_path(&out, "crawler.crawl_limits.maximum_crawl_time"),
            Some(&Value::from(20))
        );
        assert_eq!(
            get_path(&out, "scanner.insertion_point_types.insert_http_headers"),
            Some(&Value::Bool(false))
        );
        assert_eq!(
            get_path(&out, "scanner.audit_optimization.scan_speed"),
            None,
            "unchanged settings stay out"
        );
        assert_eq!(get_path(&out, "crawler.future"), Some(&Value::from(1)));
        assert_eq!(get_path(&out, "description.uuid"), Some(&Value::from("x")));
        assert_eq!(file_name_for("a/b:c"), "a_b_c.json");
    }

    /// AR-10 / F14: the Burp-config schema and the applied-key list agree
    /// with the one insertion point table, so a new type cannot be added to
    /// one place and forgotten in another.
    #[test]
    fn insertion_point_keys_match_the_one_table() {
        for t in &crate::scan_config::INSERTION_TYPES {
            let path = format!("scanner.insertion_point_types.{}", t.burp);
            assert!(APPLIED.contains(&path.as_str()), "{path} must be applied");
            assert!(
                TYPED
                    .iter()
                    .any(|(p, k)| *p == path.as_str() && *k == Kind::Bool),
                "{path} must be typed Bool"
            );
        }
        let typed: Vec<&str> = TYPED
            .iter()
            .filter(|(p, _)| p.starts_with("scanner.insertion_point_types."))
            .map(|(p, _)| *p)
            .collect();
        assert_eq!(
            typed.len(),
            crate::scan_config::INSERTION_TYPES.len(),
            "one schema key per insertion point type"
        );
    }
}
