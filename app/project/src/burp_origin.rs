//! Where a project was imported from when it came from a Burp project: saved
//! with the project and held in the session, so that an export back to Burp
//! knows what that file already has. A module of its own because both the
//! project format and the Burp code need it.

use serde::{Deserialize, Serialize};
use sha2::Digest;
use webprobe_support::hist::HistEntry;
use webprobe_support::sync::Mutex;

use crate::net::{Shared, tool_slot};

/// Files written by an export that are remembered, newest last.
const MAX_COPIES: usize = 8;

/// The Burp project a WebProbe project was imported from: what an export back
/// to Burp appends to, and which history rows that file already holds.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectBurpOrigin {
    /// Empty when nothing was imported and only [`Self::copies`] matter.
    pub path: String,
    /// The file's length and next-free address at import: a change means
    /// Burp has written to it since.
    pub length: u64,
    pub next_free: u64,
    /// The last Proxy history item number in it.
    pub last_number: u32,
    /// The newest time (unix seconds) among the imported rows.
    pub newest_time: u64,
    /// History ids the import made, as inclusive ranges.
    pub imported: Vec<(u64, u64)>,
    /// Burp's numbers of those rows: first id, last id, number of the first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub numbers: Vec<(u64, u64, u32)>,
    /// The same for rows of other Burp files that were added, which an
    /// export does not find in this one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub other_numbers: Vec<(u64, u64, u32)>,
    /// The rows that have a note or a highlight in the file. A row that
    /// differs from its mark was changed in WebProbe.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub marks: Vec<BurpMark>,
    /// What the file holds of the other tools. None when an earlier build
    /// made the record: it kept only the history.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools: Option<BurpTools>,
    /// The files exports of this project wrote, each with what it holds, so
    /// that an export onto one of them does not repeat it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub copies: Vec<ProjectBurpOrigin>,
}

/// A history row's note and highlight, as a Burp file holds them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BurpMark {
    pub id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub highlight: Option<u8>,
    /// [`digest`] of the note, 0 without one.
    #[serde(default)]
    pub note: u64,
}

impl BurpMark {
    pub fn of(entry: &HistEntry) -> Self {
        BurpMark {
            id: entry.id,
            ..Self::of_parts(entry.highlight, entry.note.as_deref())
        }
    }

    /// The mark of a row still without an id.
    pub(crate) fn of_parts(highlight: Option<u8>, note: Option<&str>) -> Self {
        let note = note.filter(|n| !n.is_empty());
        BurpMark {
            id: 0,
            highlight,
            note: note.map_or(0, |n| digest(&[n.as_bytes()])),
        }
    }

    pub fn is_plain(&self) -> bool {
        self.highlight.is_none() && self.note == 0
    }
}

/// Digests of the Repeater tabs, issues and Organizer items a file holds.
/// Two equal items have two equal entries.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BurpTools {
    #[serde(default)]
    pub repeater: Vec<u64>,
    #[serde(default)]
    pub issues: Vec<u64>,
    #[serde(default)]
    pub organizer: Vec<u64>,
}

impl ProjectBurpOrigin {
    /// Burp's number, in this file, of the history row `id`.
    pub fn number_of(&self, id: u64) -> Option<u32> {
        number_in(&self.numbers, id)
    }

    /// Burp's number of the history row `id`, whichever file it is from.
    pub fn any_number_of(&self, id: u64) -> Option<u32> {
        self.number_of(id)
            .or_else(|| number_in(&self.other_numbers, id))
    }

    /// Whether a row has another number here than in Burp.
    pub fn is_renumbered(&self) -> bool {
        let mut all = self.numbers.iter().chain(&self.other_numbers);
        all.any(|(first, _, number)| *first != u64::from(*number))
    }

    /// The file holds row `id`, as item `number` when it is one of Burp's.
    pub(crate) fn add_row(&mut self, id: u64, number: Option<u32>) {
        match self.imported.last_mut() {
            Some((_, last)) if last.checked_add(1) == Some(id) => *last = id,
            _ => self.imported.push((id, id)),
        }
        let Some(number) = number else {
            return;
        };
        match self.numbers.last_mut() {
            Some((first, last, start))
                if last.checked_add(1) == Some(id)
                    && u64::from(number) == u64::from(*start) + (id - *first) =>
            {
                *last = id;
            }
            _ => self.numbers.push((id, id, number)),
        }
    }

    /// Remember a written file in place of an older record of that path.
    pub(crate) fn add_copy(&mut self, copy: ProjectBurpOrigin) {
        self.copies.retain(|c| c.path != copy.path);
        self.copies.push(copy);
        let extra = self.copies.len().saturating_sub(MAX_COPIES);
        self.copies.drain(..extra);
    }
}

fn number_in(ranges: &[(u64, u64, u32)], id: u64) -> Option<u32> {
    let (first, _, number) = ranges
        .iter()
        .find(|(first, last, _)| (*first..=*last).contains(&id))?;
    number.checked_add(u32::try_from(id - first).ok()?)
}

/// The first eight bytes of a SHA-256 over `parts`, each with its length:
/// saved in project files, so it may not change between builds.
pub(crate) fn digest(parts: &[&[u8]]) -> u64 {
    let mut hash = sha2::Sha256::new();
    for part in parts {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part);
    }
    let hash = hash.finalize();
    u64::from_be_bytes(std::array::from_fn(|i| hash[i]))
}

#[derive(Default)]
struct OriginState {
    origin: Mutex<Option<ProjectBurpOrigin>>,
}

tool_slot!(
    /// The Burp origin, as a tool-state slot of `Shared`.
    OriginSlot(OriginState)
);

fn slot(shared: &Shared) -> OriginSlot {
    shared.tool_state.get_or_insert()
}

/// The Burp file the session's project was imported from, if it was.
pub fn origin(shared: &Shared) -> Option<ProjectBurpOrigin> {
    slot(shared).origin.lock().clone()
}

/// Put a project's origin in force (a project being opened).
pub fn set_origin(shared: &Shared, origin: Option<ProjectBurpOrigin>) {
    *slot(shared).origin.lock() = origin;
}

/// What `read` finds in the origin, which stays where it is: it can be large.
pub fn with_origin<T>(shared: &Shared, read: impl FnOnce(Option<&ProjectBurpOrigin>) -> T) -> T {
    read(slot(shared).origin.lock().as_ref())
}
