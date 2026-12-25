//! One CVE record: which of the looked-up products it is about, and which
//! versions of them.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use regex::bytes::Regex;
use serde::Deserialize;

use super::products::{self, PRODUCTS, Product};
use super::version::{Affected, End, Entry, Span, Status, Version, spans_of};

// What is read of a record; the rest is skipped while parsing.
#[derive(Deserialize)]
struct Record {
    #[serde(rename = "cveMetadata")]
    metadata: Metadata,
    #[serde(default)]
    containers: Containers,
}

#[derive(Deserialize)]
struct Metadata {
    #[serde(rename = "cveId")]
    id: String,
    #[serde(default)]
    state: String,
}

#[derive(Default, Deserialize)]
struct Containers {
    #[serde(default)]
    cna: Container,
    #[serde(default)]
    adp: Vec<Container>,
}

#[derive(Default, Deserialize)]
struct Container {
    #[serde(default)]
    affected: Vec<Item>,
}

#[derive(Deserialize)]
struct Item {
    #[serde(default)]
    vendor: Option<String>,
    #[serde(default)]
    product: Option<String>,
    #[serde(default, rename = "packageName")]
    package: Option<String>,
    #[serde(default)]
    versions: Vec<Listed>,
    #[serde(default, rename = "defaultStatus")]
    default: Option<String>,
}

#[derive(Deserialize)]
struct Listed {
    #[serde(default)]
    version: String,
    #[serde(default)]
    status: String,
    #[serde(default, rename = "versionType")]
    kind: Option<String>,
    #[serde(default, rename = "lessThan")]
    below: Option<String>,
    #[serde(default, rename = "lessThanOrEqual")]
    up_to: Option<String>,
    #[serde(default)]
    changes: Vec<Change>,
}

#[derive(Deserialize)]
struct Change {
    #[serde(default)]
    at: String,
    #[serde(default)]
    status: String,
}

/// What one record gave.
#[derive(Debug, Default)]
pub struct Found {
    pub id: String,
    /// By the name of the technology.
    pub products: BTreeMap<&'static str, Vec<Affected>>,
    /// Entries about these products that were not understood.
    pub not_understood: BTreeMap<&'static str, u32>,
}

/// Whether a record may be about one of the products: a look at its bytes,
/// which spares parsing the other 99 of 100.
pub fn may_matter(bytes: &[u8]) -> bool {
    static NAMES: LazyLock<Regex> = LazyLock::new(|| {
        let mut names: Vec<String> = PRODUCTS
            .iter()
            .flat_map(|p| p.names)
            // The records write a space also as `_`, and escape signs.
            .map(|(_, name)| {
                let signs = name.chars().map(|c| match c {
                    ' ' => r"[ _]+".to_string(),
                    c if c.is_ascii_alphanumeric() => c.to_string(),
                    c => format!(r"\\*{}", regex::escape(&c.to_string())),
                });
                signs.collect()
            })
            .collect();
        names.sort();
        names.dedup();
        let any = format!(
            r#"(?i)"(?:product|packageName)"\s*:\s*"\s*(?:{})\s*""#,
            names.join("|")
        );
        Regex::new(&any).expect("product names")
    });
    NAMES.is_match(bytes)
}

/// Whether a record names no product: most of those from before 2018, and
/// many since, have "n/a" and say in prose what they are about.
pub fn names_no_product(bytes: &[u8]) -> bool {
    static NONE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"(?i)"product"\s*:\s*"n/a""#).expect("no product"));
    NONE.is_match(bytes)
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("not a CVE record: {0}")]
pub struct NotARecord(String);

/// Read a record. `None` when it was rejected or is about no such product.
pub fn read(bytes: &[u8]) -> Result<Option<Found>, NotARecord> {
    let record: Record = serde_json::from_slice(bytes).map_err(|e| NotARecord(e.to_string()))?;
    if record.metadata.state.eq_ignore_ascii_case("REJECTED") {
        return Ok(None);
    }
    let mut found = Found {
        id: record.metadata.id,
        ..Default::default()
    };
    let containers = record.containers;
    let of_cna = affected(&containers.cna, &mut found.not_understood);
    let mut ignored = BTreeMap::new();
    let of_adp = containers.adp.iter().map(|c| affected(c, &mut ignored));
    let mut by_adp: BTreeMap<&'static str, Vec<Affected>> = BTreeMap::new();
    for (tech, more) in of_adp.flatten() {
        by_adp.entry(tech).or_default().extend(more);
    }
    found.products = of_cna;
    // The record's own author speaks first. What others added counts where
    // the author named the product and nothing that could be read of it, or
    // did not name it.
    let says = |a: &Affected| !a.entries.is_empty() || (a.default == Status::Affected && !a.partly);
    for (tech, more) in by_adp {
        let own = found.products.entry(tech).or_default();
        if !own.iter().any(says) {
            *own = more;
        }
    }
    found.products.retain(|_, all| {
        all.retain(says);
        !all.is_empty()
    });
    let any = !found.products.is_empty() || !found.not_understood.is_empty();
    Ok(any.then_some(found))
}

fn affected(
    container: &Container,
    not_understood: &mut BTreeMap<&'static str, u32>,
) -> BTreeMap<&'static str, Vec<Affected>> {
    let mut out: BTreeMap<&'static str, Vec<Affected>> = BTreeMap::new();
    for item in &container.affected {
        // A project without a vendor may be named by its package alone. One
        // with a vendor is that vendor's package, with a version of its own.
        let (vendor, name) = match (&item.vendor, &item.product) {
            (Some(vendor), Some(name)) => (vendor.as_str(), name.as_str()),
            (None, name) => match name.as_ref().or(item.package.as_ref()) {
                Some(name) => ("n/a", name.as_str()),
                None => continue,
            },
            _ => continue,
        };
        let Some(product) = products::of(vendor, name) else {
            continue;
        };
        let (read, missed) = versions(item, product);
        if missed > 0 {
            *not_understood.entry(product.tech).or_default() += missed;
        }
        out.entry(product.tech).or_default().push(read);
    }
    out
}

fn status(text: &str) -> Status {
    match text {
        "affected" => Status::Affected,
        "unaffected" => Status::Unaffected,
        _ => Status::Unknown,
    }
}

/// `text` without the name of the product and words that say nothing.
fn bare(text: &str, product: &Product) -> String {
    let mut text = products::plain(text);
    // The longest first: "apache http server 2.4".
    let mut names: Vec<String> = product.names.iter().map(|(_, n)| n.to_string()).collect();
    names.push(product.tech.to_lowercase());
    names.extend(["lts", "version", "versions"].map(String::from));
    names.sort_by_key(|n| std::cmp::Reverse(n.len()));
    while let Some(rest) = names.iter().find_map(|name| {
        let rest = text.strip_prefix(name.as_str())?.strip_prefix(' ')?;
        // "versions prior to 6.0.3" keeps its words.
        Some(rest.trim_start().to_string())
    }) {
        text = rest;
    }
    text
}

const NO_END: [&str; 3] = ["unspecified", "n/a", ""];

/// The versions of one product, and how many entries were not understood.
fn versions(item: &Item, product: &Product) -> (Affected, u32) {
    let mut entries = Vec::new();
    let mut missed = 0;
    // The start of a range whose end is in the next entry: records from
    // before the schema had ranges were turned into two entries, "9.3.0 to
    // unspecified" and "unspecified to 9.3.24".
    let mut start: Option<(Version, &str)> = None;
    for v in &item.versions {
        let text = bare(&v.version, product);
        // Commits of a repository and builds of a package, not versions.
        if matches!(v.kind.as_deref(), Some("git" | "rpm" | "deb")) {
            missed += 1;
            continue;
        }
        let end = v.below.as_deref().map(|t| (t, true));
        let end = end.or(v.up_to.as_deref().map(|t| (t, false)));
        let pending = start.take();
        // It goes on in this entry only if this one has no start of its own
        // and says the same of its versions.
        let goes_on = end.is_some() && NO_END.contains(&text.as_str());
        let pending = match pending {
            Some((from, said)) if goes_on && said == v.status => Some(from),
            Some(_) => {
                missed += 1;
                None
            }
            None => None,
        };
        let spans = match end {
            None => spans_of(&text),
            Some((end, below)) => {
                // ">=9.3.0" and "<=9.4.57" in the fields of a range.
                let text = text.strip_prefix(">=").unwrap_or(&text).trim();
                let end = bare(end, product);
                let end = end.trim_start_matches(['<', '=']).trim();
                if NO_END.contains(&end) {
                    start = Version::parse(text).map(|from| (from, v.status.as_str()));
                    missed += u32::from(start.is_none());
                    continue;
                }
                let no_start = text == "0" || NO_END.contains(&text);
                let from = match Version::parse(text) {
                    _ if no_start => Some(pending),
                    // The branches of nginx, each with its own end.
                    None if matches!(text, "mainline" | "stable" | "*") => Some(None),
                    None => None,
                    from => Some(from),
                };
                let to = match (end, Version::parse(end)) {
                    ("*", _) => Some(End::None),
                    (_, Some(to)) if below => Some(End::Below(to)),
                    (_, to) => to.map(End::UpTo),
                };
                from.zip(to)
                    .map(|(from, to)| vec![Span::Range { from, to }])
            }
        };
        let changes: Option<Vec<(Version, Status)>> = (v.changes.iter())
            .map(|c| Some((Version::parse(&c.at)?, status(&c.status))))
            .collect();
        match (spans, changes) {
            (Some(spans), Some(changes)) => {
                let status = status(&v.status);
                entries.extend(spans.into_iter().map(|span| Entry {
                    status,
                    span,
                    changes: changes.clone(),
                }));
            }
            _ => {
                tracing::debug!(target: "webprobe", event_code = "cve_list.versions", product = product.tech, text = %v.version, below = ?v.below, up_to = ?v.up_to, "versions not understood");
                missed += 1;
            }
        }
    }
    // A start whose end never came says too little.
    missed += u32::from(start.is_some());
    let affected = Affected {
        default: item.default.as_deref().map_or(Status::Unknown, status),
        entries,
        partly: missed > 0,
    };
    (affected, missed)
}
