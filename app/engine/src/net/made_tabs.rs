//! The Repeater tabs that a connected agent made (#2105). They are marked,
//! and the project keeps the mark.

use std::collections::{BTreeMap, BTreeSet};
use webprobe_support::sync::Mutex;

use super::Shared;

/// Most marks held, beside those of open tabs.
const MAX: usize = 200;
/// Longest name taken from a project file, in characters.
const MAX_NAME: usize = 100;

/// Who made a tab.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Maker {
    /// The connection, in this session; None when the project says so. Never
    /// in a project file: it is made from the agent's API key.
    pub connection: Option<String>,
    /// The name the user gave the connection, which can be empty.
    pub name: String,
}

super::tool_slot!(
    /// By the id of the tab, which a project does not keep either.
    MadeTabs(Mutex<BTreeMap<u64, Maker>>)
);

/// Mark tab `id`.
pub fn mark(shared: &Shared, id: u64, maker: Maker) {
    let slot = shared.tool_state.get_or_insert::<MadeTabs>();
    if slot.lock().len() >= MAX {
        let open: BTreeSet<u64> = shared.repeaters.lock().iter().map(|t| t.id).collect();
        slot.lock().retain(|id, _| open.contains(id));
    }
    slot.lock().insert(id, maker);
}

/// Every marked tab, also closed ones.
pub fn all(shared: &Shared) -> BTreeMap<u64, Maker> {
    shared.tool_state.get_or_insert::<MadeTabs>().lock().clone()
}

/// What a project keeps of tab `id`: the name of its maker.
pub fn saved(shared: &Shared, id: u64) -> Option<String> {
    let slot = shared.tool_state.get_or_insert::<MadeTabs>();
    slot.lock().get(&id).map(|maker| maker.name.clone())
}

/// Mark tab `id` as the project it comes from says. The file can be somebody
/// else's, so its text is held to one short line.
pub fn restore(shared: &Shared, id: u64, name: Option<&str>) {
    let Some(name) = name else { return };
    let name = name.chars().filter(|c| !c.is_control()).take(MAX_NAME);
    let maker = Maker {
        connection: None,
        name: name.collect(),
    };
    shared
        .tool_state
        .get_or_insert::<MadeTabs>()
        .lock()
        .insert(id, maker);
}
