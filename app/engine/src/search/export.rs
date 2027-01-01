//! The comments and scripts a search has listed, written out whole.
//!
//! A hit keeps the beginning of a long finding, so that a search stays small
//! in memory. The rest is read again from the hit's response.

use super::{MatchLocation, SearchHit, SearchSummary, find, hit_entry};
use crate::net::Shared;
use std::collections::HashMap;
use std::io::{Result, Write};

/// How findings are written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExportOptions {
    /// Each text once, however many pages have it.
    pub once: bool,
    /// Each text under the addresses it was found at.
    pub addresses: bool,
}

impl Default for ExportOptions {
    fn default() -> Self {
        ExportOptions {
            once: true,
            addresses: true,
        }
    }
}

/// One comment or script.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding<'a> {
    pub text: String,
    pub urls: Vec<&'a str>,
    /// False when the rest of the text could not be read any more: its
    /// responses are gone or were changed.
    pub whole: bool,
}

/// What was written.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Written {
    pub findings: usize,
    /// How many of them are only the beginning.
    pub cut: usize,
}

/// Hand each comment and script of `hits` to `each`, in their order; one that
/// was found at several addresses once, when `once` is set. Responses are
/// read one at a time.
pub fn findings<'a>(
    shared: &Shared,
    hits: &'a [SearchHit],
    once: bool,
    each: &mut dyn FnMut(Finding<'a>) -> Result<()>,
) -> Result<()> {
    let mut groups: Vec<Vec<&'a SearchHit>> = Vec::new();
    let mut group_of: HashMap<u64, usize> = HashMap::new();
    for hit in hits {
        let listed = matches!(
            hit.location,
            Some(MatchLocation::Comment | MatchLocation::Script)
        );
        if !listed {
            continue;
        }
        let at = match once {
            true => *group_of.entry(hit.mark).or_insert(groups.len()),
            false => groups.len(),
        };
        match groups.get_mut(at) {
            Some(group) => group.push(hit),
            None => groups.push(vec![hit]),
        }
    }
    for group in groups {
        let kept = &group[0].excerpt;
        let read = match find::is_cut(kept) {
            true => group.iter().find_map(|hit| whole(shared, hit)),
            false => Some(kept.clone()),
        };
        each(Finding {
            whole: read.is_some(),
            text: read.unwrap_or_else(|| kept.clone()),
            urls: group.iter().map(|hit| hit.url.as_str()).collect(),
        })?;
    }
    Ok(())
}

/// The whole text of a hit, when its response still has it.
fn whole(shared: &Shared, hit: &SearchHit) -> Option<String> {
    let entry = hit_entry(shared, hit)?;
    let (content_type, body) = find::response_text(entry.resp_raw.as_deref()?);
    let all = match hit.location? {
        MatchLocation::Comment => find::find_comments(&content_type, &entry.path, &body),
        MatchLocation::Script => find::find_scripts(&content_type, &entry.path, &body),
        _ => return None,
    };
    all.into_iter().find(|text| find::mark(text) == hit.mark)
}

/// Write the findings of `hits` as text, with an empty line after each. What
/// the export itself says is on lines of their own that begin with "# ":
/// addresses, and what is missing.
pub fn write_text(
    shared: &Shared,
    hits: &[SearchHit],
    options: ExportOptions,
    summary: Option<&SearchSummary>,
    out: &mut dyn Write,
) -> Result<Written> {
    let stopped = summary.map(|s| (s.truncated, s.cancelled));
    match stopped {
        Some((true, _)) => writeln!(
            out,
            "# The search stopped at its limit of results. There may be more findings.\n"
        )?,
        Some((_, true)) => writeln!(
            out,
            "# The search was cancelled. There may be more findings.\n"
        )?,
        _ => {}
    }
    let mut written = Written::default();
    findings(shared, hits, options.once, &mut |finding| {
        if options.addresses {
            for url in &finding.urls {
                writeln!(out, "# {url}")?;
            }
        }
        if !finding.whole {
            written.cut += 1;
            writeln!(
                out,
                "# Only the beginning: the response it was found in is gone or was changed."
            )?;
        }
        written.findings += 1;
        write!(out, "{}\n\n", finding.text)
    })?;
    Ok(written)
}
