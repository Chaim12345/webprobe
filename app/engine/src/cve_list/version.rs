//! Versions as CVE records write them, and whether a version a server names
//! lies in what a record says.
//!
//! The order is the plain one: numbers compared part by part. The version a
//! banner shows has numbers only; a record may name a pre-release
//! (`9.0.0.M1`), which comes before the release with the same numbers.

use std::cmp::Ordering;
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};

/// A version, or a branch of them (`8.1.*`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "String", try_from = "String")]
pub struct Version {
    numbers: Vec<u64>,
    /// Before the release with these numbers.
    pre: bool,
    /// Every version that begins with these numbers.
    branch: bool,
}

/// A text that is not a version.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("\"{0}\" is not a version")]
pub struct NotAVersion(String);

impl From<Version> for String {
    fn from(v: Version) -> String {
        let numbers: Vec<String> = v.numbers.iter().map(u64::to_string).collect();
        let end = match (v.branch, v.pre) {
            (true, _) => ".*",
            (_, true) => "-pre",
            _ => "",
        };
        numbers.join(".") + end
    }
}

impl TryFrom<String> for Version {
    type Error = NotAVersion;
    fn try_from(text: String) -> Result<Self, NotAVersion> {
        Version::parse(&text).ok_or(NotAVersion(text))
    }
}

/// Numbers, then `.x` or `.*`, then whatever a project puts after them.
static SHAPE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^v?(\d+(?:\.\d+)*)((?:\.[x*])+)?\.?(?:[-_.+ ]?([a-z][a-z0-9._+ -]*))?$")
        .expect("version shape")
});
/// Words for something before the release.
static BEFORE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:a|b|m|c|rc|cr|alpha|beta|milestone|canary|next|dev|pre|preview|snapshot|nightly|git)(?:[^a-z]|$)")
        .expect("pre-release words")
});
/// Words for the release itself or a build of it.
static AFTER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:v\d|final|ga|release|stable|lts|p\d|sp\d|patch)").expect("release words")
});

impl Version {
    /// `text` as a record writes it; `None` when it is not one version.
    pub fn parse(text: &str) -> Option<Version> {
        let text = text.trim().to_lowercase();
        let found = SHAPE.captures(&text)?;
        let numbers: Option<Vec<u64>> = found[1].split('.').map(|n| n.parse().ok()).collect();
        let rest = found.get(3).map_or("", |m| m.as_str());
        let pre = BEFORE.is_match(rest);
        if !rest.is_empty() && !pre && !AFTER.is_match(rest) {
            return None;
        }
        Some(Version {
            numbers: numbers?,
            pre,
            branch: found.get(2).is_some(),
        })
    }

    /// Whether it is one release, with at least `parts` numbers.
    pub fn is_whole(&self, parts: usize) -> bool {
        !self.pre && !self.branch && self.numbers.len() >= parts
    }

    /// This version, as a server shows it, against one of a record.
    fn against(&self, record: &Version) -> Ordering {
        let len = self.numbers.len().max(record.numbers.len());
        let part = |v: &Version, i: usize| v.numbers.get(i).copied().unwrap_or(0);
        (0..len)
            .map(|i| part(self, i).cmp(&part(record, i)))
            .find(|o| o.is_ne())
            .unwrap_or_else(|| record.pre.cmp(&self.pre))
    }

    fn in_branch(&self, branch: &Version) -> bool {
        self.numbers.starts_with(&branch.numbers)
    }

    /// Whether `end` is a version of the branch this one is in (1.22.0 and
    /// 1.22.1) and this one is not before it.
    fn is_past_in_its_branch(&self, end: &End) -> bool {
        let (End::Below(to) | End::UpTo(to)) = end else {
            return false;
        };
        let len = to.numbers.len();
        !to.branch
            && len >= 2
            && self.numbers.len() >= len
            && self.numbers[..len - 1] == to.numbers[..len - 1]
            && !end.holds(self)
    }
}

/// The upper end of a range.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum End {
    None,
    Below(Version),
    UpTo(Version),
}

impl End {
    fn holds(&self, v: &Version) -> bool {
        match self {
            End::None => true,
            // `2.*` as an end is the end of that branch, not its start.
            End::Below(to) | End::UpTo(to) if to.branch => v.in_branch(to) || v.against(to).is_lt(),
            End::Below(to) => v.against(to).is_lt(),
            End::UpTo(to) => v.against(to).is_le(),
        }
    }
}

/// The versions one entry of a record is about.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Span {
    One(Version),
    Range { from: Option<Version>, to: End },
}

impl Span {
    pub fn holds(&self, v: &Version) -> bool {
        match self {
            Span::One(one) if one.branch => v.in_branch(one),
            Span::One(one) => v.against(one).is_eq(),
            Span::Range { from, to } => {
                from.as_ref().is_none_or(|from| v.against(from).is_ge()) && to.holds(v)
            }
        }
    }

    /// Everything, as a list of spans.
    fn all() -> Vec<Span> {
        vec![Span::Range {
            from: None,
            to: End::None,
        }]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Status {
    Affected,
    Unaffected,
    Unknown,
}

/// One entry of a record's `versions`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub status: Status,
    pub span: Span,
    /// From these versions on, the status is another one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changes: Vec<(Version, Status)>,
}

/// What a record says of the versions of one product.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Affected {
    /// Of every version no entry is about.
    pub default: Status,
    pub entries: Vec<Entry>,
    /// Some entries were not understood, so the default says nothing.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub partly: bool,
}

impl Affected {
    /// The status of versions no entry is about. The default says nothing
    /// when an entry was not understood. Neither does "affected" beside
    /// entries that are all "affected" too: a record that lists 8.1.0 to
    /// 8.1.29 as affected does not mean 8.1.29 by its default.
    fn of_the_rest(&self) -> Status {
        let says_unaffected = |e: &Entry| {
            e.status == Status::Unaffected || e.changes.iter().any(|c| c.1 == Status::Unaffected)
        };
        let contradicts = self.default == Status::Affected
            && !self.entries.is_empty()
            && !self.entries.iter().any(says_unaffected);
        if self.partly || contradicts {
            Status::Unknown
        } else {
            self.default
        }
    }

    /// The algorithm of the CVE schema (`versions.md`): the first entry that
    /// holds `v` decides, with its changes, else the default.
    pub fn status(&self, v: &Version) -> Status {
        let Some(entry) = self.entries.iter().find(|e| e.span.holds(v)) else {
            return self.of_the_rest();
        };
        let mut status = entry.status;
        for (at, then) in &entry.changes {
            if v.against(at).is_ge() {
                status = *then;
            }
        }
        // A record with a fix for each branch and a range that is open at
        // one side ("below 1.23.2" and "below 1.22.1", or "1.31.0 to 1.31.11"
        // and "1.21.4 to all") means the version's own branch: 1.22.1 and
        // 1.31.11 have the fix although the open range holds them.
        let open = matches!(
            entry.span,
            Span::Range { from: None, .. } | Span::Range { to: End::None, .. }
        );
        let fixed = |e: &Entry| {
            e.status == Status::Affected
                && matches!(&e.span, Span::Range { to, .. } if v.is_past_in_its_branch(to))
        };
        if status == Status::Affected && open && self.entries.iter().any(fixed) {
            return Status::Unaffected;
        }
        // The same record is no word on the branches after its last fix:
        // 1.33.0 came after 1.31.11.
        let ends = self.entries.iter().filter_map(|e| match &e.span {
            Span::Range { to, .. } if e.status == Status::Affected && *to != End::None => Some(to),
            _ => None,
        });
        let no_end = matches!(entry.span, Span::Range { to: End::None, .. });
        let mut ends = ends.peekable();
        if status == Status::Affected
            && no_end
            && ends.peek().is_some()
            && ends.all(|to| !to.holds(v))
        {
            return Status::Unaffected;
        }
        status
    }
}

const VERSION: &str = r"v?\d+(?:\.[0-9x*]+)*(?:[-_.+ ]?(?:alpha|beta|rc|cr|m|stable|canary|next|dev|preview)[-_. ]?\d*)?";

static COMPARISONS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:(?:>=|<=|<|>|=)\s*[0-9v][^\s,<>=]*[\s,]*)+$").expect("comparisons")
});
static COMPARISON: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(>=|<=|<|>|=)\s*([0-9v][^\s,<>=]*)").expect("comparison"));
static FROM_TO: LazyLock<Regex> = LazyLock::new(|| {
    // "3.0.0-3.9.24" is a range and "11.0.0-1" is not: the end has a dot.
    let end = r"\d+\.[0-9][0-9.a-z]*(?:-[a-z]+[0-9.]*)?";
    Regex::new(&format!(
        r"^(?:from )?({VERSION})\s*(?:to|through|up to|–|-)\s*({end})$"
    ))
    .expect("from to")
});
static BEFORE_ONE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"^(?:all )?(?:versions? )?(?:({VERSION}) (?:versions? )?)?(prior to|before|below|through|up to|up to and including)(?: versions?)? ({VERSION})$"
    ))
    .expect("before")
});
static AND_ON: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"^(?:lts )?({VERSION}) and (earlier|prior|below|older|later|newer|above)(?: versions?)?$"
    ))
    .expect("and earlier")
});

/// What the text of an entry without `lessThan` says. Records from before
/// the schema had ranges, and many since, write them in words. `None` when
/// it is not one of the forms below: a guess would be a false finding.
pub fn spans_of(text: &str) -> Option<Vec<Span>> {
    let text = text.trim();
    if matches!(text, "*" | "all" | "all versions") {
        return Some(Span::all());
    }
    let range = |from: Option<Version>, to: End| Some(vec![Span::Range { from, to }]);
    if COMPARISONS.is_match(text) {
        let (mut from, mut to) = (None, End::None);
        for part in COMPARISON.captures_iter(text) {
            let version = Version::parse(&part[2])?;
            match &part[1] {
                ">=" if from.is_none() => from = Some(version),
                "<" if to == End::None => to = End::Below(version),
                "<=" if to == End::None => to = End::UpTo(version),
                "=" if from.is_none() && to == End::None && part[0].len() == text.len() => {
                    return Some(vec![Span::One(version)]);
                }
                // ">" and anything said twice.
                _ => return None,
            }
        }
        return range(from, to);
    }
    if let Some(version) = Version::parse(text) {
        return Some(vec![Span::One(version)]);
    }
    if let Some(found) = FROM_TO.captures(text) {
        let to = End::UpTo(Version::parse(&found[2])?);
        return range(Some(Version::parse(&found[1])?), to);
    }
    if let Some(found) = BEFORE_ONE.captures(text) {
        let from = match found.get(1) {
            Some(from) => Some(Version::parse(from.as_str())?),
            None => None,
        };
        let end = Version::parse(&found[3])?;
        let includes = matches!(&found[2], "through" | "up to" | "up to and including");
        return range(
            from,
            if includes {
                End::UpTo(end)
            } else {
                End::Below(end)
            },
        );
    }
    if let Some(found) = AND_ON.captures(text) {
        let version = Version::parse(&found[1])?;
        return match &found[2] {
            "later" | "newer" | "above" => range(Some(version), End::None),
            _ => range(None, End::UpTo(version)),
        };
    }
    // The branch, then the versions: "2.4 2.4.49", "9 9.0.40 to 9.0.53",
    // "7.3.x < 7.3.6".
    if let Some((branch, rest)) = text.split_once(' ')
        && let Some(branch) = Version::parse(branch)
        && branch.numbers.len() <= 2
        && rest.starts_with(|c: char| c.is_ascii_digit() || "<>=".contains(c))
    {
        let mut spans = spans_of(rest)?;
        for span in &mut spans {
            if let Span::Range { from, .. } = span {
                from.get_or_insert_with(|| branch.clone());
            }
        }
        return Some(spans);
    }
    // Several of them.
    let parts: Vec<&str> = text.split(['&', ',']).map(str::trim).collect();
    if parts.len() < 2 || parts.iter().any(|p| p.is_empty()) {
        return None;
    }
    let spans: Option<Vec<Vec<Span>>> = parts.iter().map(|p| spans_of(p)).collect();
    spans.map(|s| s.concat())
}
