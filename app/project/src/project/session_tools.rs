//! Repeater tabs and Organizer items between a session and a project, for
//! every session without a desktop window: a headless run, the REST API and
//! the tools. The desktop saves and restores them itself, with what only it
//! holds (groups, "Override SNI", WebSocket sessions).

use super::{
    ProjectData, ProjectOrganizerCollection, ProjectOrganizerItem, ProjectRepeater,
    ProjectRepeaterGroup, ProjectRepeaterHistory, ProjectWsTab,
};
use crate::conversion_tags::traffic;
use crate::net::{RepHistoryEntry, RepTab, Shared, made_tabs};
use webprobe_support::organizer::{Collection, OrganizerItem, Status};
use webprobe_support::util::{b64_decode, b64_encode};

/// The session's tabs, without the empty one it starts with. Of a WebSocket
/// tab only its target is known here. `responses`: with those of each tab's
/// sent history, which an export to Burp does not use.
pub fn repeaters_of(shared: &Shared, responses: bool) -> Vec<ProjectRepeater> {
    let tabs = shared.repeaters.lock();
    tabs.iter()
        .filter(|tab| tab.ws.is_some() || !(tab.host.is_empty() && tab.request.is_empty()))
        .map(|tab| ProjectRepeater {
            made_by: made_tabs::saved(shared, tab.id),
            text_tags: traffic::saved(shared, tab.id),
            ..saved_tab(tab, responses)
        })
        .collect()
}

fn saved_tab(tab: &RepTab, responses: bool) -> ProjectRepeater {
    let (response, response_b64) = ProjectRepeater::encode_response(tab.response.as_deref());
    ProjectRepeater {
        name: tab.name.clone(),
        host: tab.host.clone(),
        port: tab.port,
        https: tab.https,
        request: tab.request.clone(),
        response,
        result_line: tab.result_line.clone(),
        response_b64,
        request_body_b64: ProjectRepeater::encode_request_body(&tab.request),
        history: tab
            .history
            .iter()
            .map(|sent| {
                let (response, response_b64) = ProjectRepeater::encode_response(
                    sent.response.as_deref().filter(|_| responses),
                );
                ProjectRepeaterHistory {
                    request: sent.request.clone(),
                    response,
                    response_b64,
                    status: sent.status.clone(),
                    request_body_b64: match &sent.request_body {
                        Some(body) => Some(b64_encode(body)),
                        None => ProjectRepeater::encode_request_body(&sent.request),
                    },
                }
            })
            .collect(),
        sni: None,
        made_by: None,
        options: None,
        text_tags: Vec::new(),
        ws: tab.ws.map(|_| ProjectWsTab {
            host: tab.host.clone(),
            port: tab.port,
            tls: tab.https,
            handshake: tab.request.clone(),
        }),
    }
}

pub(crate) fn organizer_of(shared: &Shared) -> Vec<ProjectOrganizerItem> {
    let slot = shared.organizer();
    let organizer = slot.lock();
    organizer.items.iter().map(saved_organizer_item).collect()
}

/// An Organizer item as a project file holds it.
pub fn saved_organizer_item(item: &OrganizerItem) -> ProjectOrganizerItem {
    ProjectOrganizerItem {
        id: item.id,
        timestamp: item.created,
        title: item.name.clone(),
        host: String::new(),
        path: String::new(),
        request: item.request.to_string(),
        response: Some(item.response.to_string()),
        request_b64: item.request_raw.as_deref().map(b64_encode),
        response_b64: item.response_raw.as_deref().map(b64_encode),
        comment: item.note.clone(),
        collection: item.collection,
        status: item.status.name().to_string(),
        highlight: item.highlight,
        service_host: item.service_host.clone(),
        service_port: item.service_port,
        service_https: item.service_https,
        tool: item.tool.clone(),
    }
}

pub(super) fn collections_of(shared: &Shared) -> Vec<ProjectOrganizerCollection> {
    let slot = shared.organizer();
    let organizer = slot.lock();
    organizer
        .collections
        .iter()
        .map(|c| ProjectOrganizerCollection {
            id: c.id,
            name: c.name.clone(),
            description: c.description.clone(),
        })
        .collect()
}

/// `tab` for a session, under an id of its own. None for a WebSocket tab,
/// whose session only the desktop and the core crate can make.
fn session_tab(shared: &Shared, tab: &ProjectRepeater) -> Option<RepTab> {
    if tab.ws.is_some() {
        return None;
    }
    // The history first, so the live request's own bytes win a lookup by
    // text (AR-09), as in the desktop.
    for sent in &tab.history {
        sent.restore_request_body();
    }
    tab.restore_request_body();
    let id = shared.rep.new_tab_id();
    made_tabs::restore(shared, id, tab.made_by.as_deref());
    traffic::restore(shared, id, &tab.text_tags);
    Some(RepTab {
        id,
        name: tab.name.clone(),
        host: tab.host.clone(),
        port: tab.port,
        https: tab.https,
        request: tab.request.clone(),
        response: tab.response_bytes().map(Into::into),
        result_line: tab.result_line.clone(),
        history: tab
            .history
            .iter()
            .map(|sent| {
                std::sync::Arc::new(RepHistoryEntry {
                    request: sent.request.clone(),
                    response: RepHistoryEntry::kept(sent.response_bytes().as_deref()),
                    status: sent.status.clone(),
                    request_body: sent.request_body(),
                })
            })
            .collect(),
        hist_pos: tab.history.len(),
        response_sources: Vec::new(),
        ws: None,
    })
}

/// A project's Organizer item as the session holds it.
pub fn session_organizer_item(item: &ProjectOrganizerItem) -> OrganizerItem {
    let bytes = |b64: &Option<String>| b64_decode(b64.as_deref()?).ok().map(Into::into);
    OrganizerItem {
        id: item.id,
        name: item.title.clone(),
        note: item.comment.clone(),
        request: item.request.as_str().into(),
        response: item.response.as_deref().unwrap_or_default().into(),
        request_raw: bytes(&item.request_b64),
        response_raw: bytes(&item.response_b64),
        created: item.timestamp,
        collection: item.collection,
        status: Status::from_name(&item.status),
        highlight: item.highlight,
        service_host: item.service_host.clone(),
        service_port: item.service_port,
        service_https: item.service_https,
        tool: item.tool.clone(),
    }
}

/// Put a project's tabs and Organizer in the session in place of its own.
pub(super) fn replace(shared: &Shared, data: &ProjectData) {
    let tabs = session_tabs(shared, &data.repeaters);
    *shared.repeaters.lock() = tabs;
    let slot = shared.organizer();
    let mut organizer = slot.lock();
    organizer.items = data.organizer.iter().map(session_organizer_item).collect();
    organizer.collections = data
        .organizer_collections
        .iter()
        .map(|c| Collection {
            id: c.id,
            name: c.name.clone(),
            description: c.description.clone(),
        })
        .collect();
    organizer.repair_collections();
    let last = organizer.collections.iter().map(|c| c.id).max();
    organizer.next_collection_id = last.unwrap_or(0) + 1;
    let last = organizer.items.iter().map(|i| i.id).max();
    organizer.next_id = last.unwrap_or(0) + 1;
}

/// Add tabs and Organizer items to the session's own, which stay as they are.
pub(crate) fn add(
    shared: &Shared,
    repeaters: &[ProjectRepeater],
    organizer: &[ProjectOrganizerItem],
) {
    let tabs = session_tabs(shared, repeaters);
    shared.repeaters.lock().extend(tabs);
    let slot = shared.organizer();
    let mut held = slot.lock();
    for item in organizer {
        let last = held.items.iter().map(|i| i.id).max().unwrap_or(0);
        let id = held.next_id.max(last + 1);
        held.next_id = id + 1;
        held.items.push(OrganizerItem {
            id,
            // Its collection is one of another project.
            collection: 0,
            ..session_organizer_item(item)
        });
    }
}

fn session_tabs(shared: &Shared, saved: &[ProjectRepeater]) -> Vec<RepTab> {
    let tabs: Vec<RepTab> = saved
        .iter()
        .filter_map(|tab| session_tab(shared, tab))
        .collect();
    let left = saved.len() - tabs.len();
    if left > 0 {
        shared.log(&format!(
            "{left} WebSocket Repeater tab(s) of the project stay in its file: only the desktop app opens them"
        ));
    }
    tabs
}

/// The tabs and groups a save writes over the project it opened: `now` with
/// what the session does not hold of them. WebSocket tabs, groups and
/// "Override SNI" stay with the tabs they had; a session that changed nothing
/// gives back exactly what the project had.
pub(super) fn over(
    now: Vec<ProjectRepeater>,
    base: &ProjectData,
) -> (Vec<ProjectRepeater>, Vec<ProjectRepeaterGroup>) {
    let mut free: Vec<bool> = base.repeaters.iter().map(|t| t.ws.is_none()).collect();
    // Where each tab of the project is now.
    let mut places: Vec<Option<usize>> = vec![None; base.repeaters.len()];
    let mut tabs = Vec::with_capacity(base.repeaters.len().max(now.len()));
    for mut tab in now {
        let found = base.repeaters.iter().enumerate().position(|(i, old)| {
            free[i]
                && (&old.name, &old.host, old.port, old.https)
                    == (&tab.name, &tab.host, tab.port, tab.https)
        });
        if let Some(found) = found {
            // WebSocket tabs before this one keep their place.
            keep_sockets(base, found, &mut places, &mut tabs);
            free[found] = false;
            places[found] = Some(tabs.len());
            tab.sni.clone_from(&base.repeaters[found].sni);
            tab.options = base.repeaters[found].options;
        }
        tabs.push(tab);
    }
    keep_sockets(base, base.repeaters.len(), &mut places, &mut tabs);
    let groups = base
        .repeater_groups
        .iter()
        .map(|group| ProjectRepeaterGroup {
            tabs: group
                .tabs
                .iter()
                .filter_map(|at| places.get(*at).copied().flatten())
                .collect(),
            ..group.clone()
        })
        .filter(|group| !group.tabs.is_empty())
        .collect();
    (tabs, groups)
}

/// Append the WebSocket tabs among the first `end` of the project that are
/// not in `tabs` yet.
fn keep_sockets(
    base: &ProjectData,
    end: usize,
    places: &mut [Option<usize>],
    tabs: &mut Vec<ProjectRepeater>,
) {
    for (place, old) in places.iter_mut().zip(&base.repeaters).take(end) {
        if old.ws.is_some() && place.is_none() {
            *place = Some(tabs.len());
            tabs.push(old.clone());
        }
    }
}
