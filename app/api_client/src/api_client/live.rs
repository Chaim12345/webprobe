//! The engine's copy of the project's API client section. The tools read
//! and change it here, and project load and save go through it, so that
//! what a tool imported is what gets saved.

use super::{Collection, Item, ProjectApiClient, Reached, coverage_key};
use crate::api_workbench::Vars;
use crate::net::{Shared, tool_slot};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use webprobe_support::ids::new_item_uuid;
use webprobe_support::sync::Mutex;

#[derive(Default)]
struct LiveState {
    section: Mutex<Arc<ProjectApiClient>>,
    revision: AtomicU64,
    /// By collection id.
    session: Mutex<BTreeMap<String, SessionVars>>,
    session_revision: AtomicU64,
}

/// A variable a script set while no environment was active.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionVar {
    pub value: String,
    pub secret: bool,
}

/// What scripts did to a collection's variables in this session; None is a
/// variable a script unset. Held in memory only: never saved or exported.
pub type SessionVars = BTreeMap<String, Option<SessionVar>>;

pub fn session_variables(shared: &Shared, collection: &str) -> SessionVars {
    let held = slot(shared).session.lock().get(collection).cloned();
    held.unwrap_or_default()
}

/// A number that grows with every change of the session's variables.
pub fn session_revision(shared: &Shared) -> u64 {
    slot(shared).session_revision.load(Ordering::SeqCst)
}

/// Keep these for the later sends of `collection`.
pub(super) fn keep_for_session(shared: &Shared, collection: &str, changes: SessionVars) {
    if changes.is_empty() {
        return;
    }
    let slot = slot(shared);
    slot.session
        .lock()
        .entry(collection.to_string())
        .or_default()
        .extend(changes);
    slot.session_revision.fetch_add(1, Ordering::SeqCst);
}

/// `vars` with the session's changes over them.
pub fn overlay_session(vars: &mut Vars, session: &SessionVars) {
    for (name, var) in session {
        match var {
            Some(var) => vars.set(name, &var.value),
            None => vars.unset(name),
        }
    }
}

tool_slot!(
    /// The API client's live section, as a tool-state slot of `Shared`.
    ApiClientSlot(LiveState)
);

fn slot(shared: &Shared) -> ApiClientSlot {
    shared.tool_state.get_or_insert()
}

/// The section as it is now. Cheap: the copy is shared until a change.
pub fn current(shared: &Shared) -> Arc<ProjectApiClient> {
    slot(shared).section.lock().clone()
}

/// A number that grows with every change, for a UI to cache by.
pub fn revision(shared: &Shared) -> u64 {
    slot(shared).revision.load(Ordering::SeqCst)
}

/// Put `section` in force (a project being opened).
pub fn replace(shared: &Shared, section: ProjectApiClient) {
    let slot = slot(shared);
    let mut held = slot.section.lock();
    // Unchanged is not a change: nothing needs redrawing or saving.
    if **held != section {
        // Another project's collections keep nothing of this one's.
        slot.session
            .lock()
            .retain(|id, _| section.collections.iter().any(|c| c.id == *id));
        *held = Arc::new(section);
        slot.revision.fetch_add(1, Ordering::SeqCst);
    }
}

/// Change the section in one step. `change` must leave it alone when it
/// returns an error.
pub fn update<T, E>(
    shared: &Shared,
    change: impl FnOnce(&mut ProjectApiClient) -> Result<T, E>,
) -> Result<T, E> {
    let slot = slot(shared);
    let mut held = slot.section.lock();
    let out = change(Arc::make_mut(&mut held))?;
    slot.revision.fetch_add(1, Ordering::SeqCst);
    Ok(out)
}

/// Record that these requests of a collection got this far. A collection
/// the project does not hold is not recorded, and nothing changes (so
/// nothing redraws) when all of them were there already.
pub fn mark(shared: &Shared, collection: &str, requests: &[String], what: Reached) {
    let slot = slot(shared);
    let mut held = slot.section.lock();
    if !held.collections.iter().any(|c| c.id == collection) {
        return;
    }
    let news: Vec<String> = requests
        .iter()
        .map(|r| coverage_key(collection, r))
        .filter(|key| {
            let mut now = held.coverage.get(key).copied().unwrap_or_default();
            now.reach(what)
        })
        .collect();
    if news.is_empty() {
        return;
    }
    let section = Arc::make_mut(&mut held);
    for key in news {
        section.coverage.entry(key).or_default().reach(what);
    }
    slot.revision.fetch_add(1, Ordering::SeqCst);
}

/// A short id: the random tail of a UUID.
pub fn new_id() -> String {
    let uuid = new_item_uuid();
    uuid.rsplit('-').next().unwrap_or(&uuid).to_string()
}

fn number_requests(items: &mut [Item], seen: &mut BTreeSet<String>) {
    for item in items {
        match item {
            Item::Folder(f) => number_requests(&mut f.items, seen),
            Item::Request(r) => {
                if r.id.is_empty() || seen.contains(&r.id) {
                    r.id = new_id();
                }
                seen.insert(r.id.clone());
            }
        }
    }
}

/// Add an imported collection, giving it and its requests ids where they
/// have none or one already taken (the same file imported twice). Returns
/// the collection's id.
pub fn add_collection(section: &mut ProjectApiClient, mut collection: Collection) -> String {
    if collection.id.is_empty() || section.collections.iter().any(|c| c.id == collection.id) {
        collection.id = new_id();
    }
    number_requests(&mut collection.items, &mut BTreeSet::new());
    let id = collection.id.clone();
    section.collections.push(collection);
    id
}
