//! The Repeater tabs that a connected agent made (#2105). They are marked,
//! and the project keeps the mark.

use std::collections::{BTreeMap, BTreeSet};
use webprobe_support::sync::Mutex;

use super::{RepTab, Shared, TabResponse};
use webprobe_session::history::Shot;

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

/// The newest answer the history has for exactly this request to this
/// target, with the id of its item. An agent often makes a tab of a request it
/// has sent already: the tab then shows what came back.
pub fn answer_in_history(shared: &Shared, tab: &RepTab) -> Option<(u64, TabResponse)> {
    answers(&shared.history.shot(), &[tab]).pop().flatten()
}

fn answers(history: &Shot, tabs: &[&RepTab]) -> Vec<Option<(u64, TabResponse)>> {
    let lines: Vec<(&str, &str)> = tabs
        .iter()
        .map(|tab| {
            let mut words = tab.request.split([' ', '\r', '\n']);
            (
                words.next().unwrap_or_default(),
                words.next().unwrap_or_default(),
            )
        })
        .collect();
    let mut found: Vec<_> = tabs.iter().map(|_| None).collect();
    let mut left = tabs.len();
    for row in (0..history.len()).rev().filter_map(|at| history.at(at)) {
        if left == 0 {
            break;
        }
        for (i, tab) in tabs.iter().enumerate() {
            // What is in memory first: a message may be in a file.
            if found[i].is_some()
                || (row.method(), row.path()) != lines[i]
                || (row.port, row.https) != (tab.port, tab.https)
                || !row.host().eq_ignore_ascii_case(&tab.host)
            {
                continue;
            }
            if let Some(response) = row.response()
                && *row.request() == *tab.request.as_bytes()
                && !response.is_empty()
            {
                found[i] = Some((row.id, response.to_vec().into()));
                left -= 1;
            }
        }
    }
    found
}

/// The status line of a tab whose answer is item `id` of the history.
pub fn answered_by(id: u64) -> String {
    format!("Response from HTTP history #{id}")
}

/// Give every marked tab that has no answer the one the history has.
pub fn fill_answers(shared: &Shared) {
    let marked = all(shared);
    let mut tabs = shared.repeaters.lock();
    let bare: Vec<usize> = (0..tabs.len())
        .filter(|&i| {
            let tab = &tabs[i];
            let unsent = tab.response.is_none() && tab.history.is_empty() && tab.ws.is_none();
            unsent && marked.contains_key(&tab.id)
        })
        .collect();
    if bare.is_empty() {
        return;
    }
    let asked: Vec<&RepTab> = bare.iter().map(|&i| &tabs[i]).collect();
    let found = answers(&shared.history.shot(), &asked);
    for (i, answer) in bare.into_iter().zip(found) {
        if let Some((id, response)) = answer {
            tabs[i].response = Some(response);
            tabs[i].result_line = answered_by(id);
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::HistEntry;

    const REQUEST: &str = "GET /a?b=1 HTTP/1.1\r\nHost: a.test\r\nCookie: s=1\r\n\r\n";

    fn sent(shared: &Shared, id: u64, host: &str, request: &str, answer: Option<&str>) {
        shared.history.push(HistEntry {
            id,
            method: "GET".into(),
            host: host.into(),
            port: 443,
            https: true,
            path: "/a?b=1".into(),
            req_raw: request.as_bytes().to_vec().into(),
            resp_raw: answer.map(|a| a.as_bytes().to_vec().into()),
            ..Default::default()
        });
    }

    fn tab(id: u64, request: &str) -> RepTab {
        RepTab {
            id,
            name: "t".into(),
            host: "A.test".into(),
            port: 443,
            https: true,
            request: request.into(),
            response: None,
            result_line: String::new(),
            history: Vec::new(),
            hist_pos: 0,
            response_sources: Vec::new(),
            ws: None,
        }
    }

    /// Only the same request to the same target counts, and of those the
    /// newest that was answered.
    #[test]
    fn a_tab_gets_the_newest_answer_to_its_very_request() {
        let shared = Shared::in_memory();
        let other = REQUEST.replace("s=1", "s=2");
        sent(
            &shared,
            1,
            "a.test",
            REQUEST,
            Some("HTTP/1.1 200 OK\r\n\r\nold"),
        );
        sent(
            &shared,
            2,
            "a.test",
            REQUEST,
            Some("HTTP/1.1 200 OK\r\n\r\nnew"),
        );
        sent(&shared, 3, "a.test", REQUEST, None);
        sent(
            &shared,
            4,
            "b.test",
            REQUEST,
            Some("HTTP/1.1 200 OK\r\n\r\nb"),
        );
        sent(
            &shared,
            5,
            "a.test",
            &other,
            Some("HTTP/1.1 403 No\r\n\r\n"),
        );

        let (id, response) = answer_in_history(&shared, &tab(1, REQUEST)).unwrap();
        assert_eq!(id, 2);
        assert!(response.ends_with(b"new"));
        let unsent = REQUEST.replace("s=1", "s=3");
        assert!(answer_in_history(&shared, &tab(1, &unsent)).is_none());
        let plain = RepTab {
            https: false,
            ..tab(1, REQUEST)
        };
        assert!(answer_in_history(&shared, &plain).is_none());
    }

    /// Only tabs an agent made, and none that has an answer of its own.
    #[test]
    fn a_project_shows_the_answers_of_the_tabs_agents_made() {
        let shared = Shared::in_memory();
        sent(
            &shared,
            7,
            "a.test",
            REQUEST,
            Some("HTTP/1.1 200 OK\r\n\r\nyes"),
        );
        let own = RepTab {
            response: Some(b"HTTP/1.1 500 No\r\n\r\n".to_vec().into()),
            result_line: "Done".into(),
            ..tab(12, REQUEST)
        };
        *shared.repeaters.lock() = vec![tab(10, REQUEST), tab(11, REQUEST), own];
        restore(&shared, 10, Some("agent"));
        restore(&shared, 12, Some("agent"));
        fill_answers(&shared);
        let tabs = shared.repeaters.lock();
        assert!(tabs[0].response.as_deref().unwrap().ends_with(b"yes"));
        assert_eq!(tabs[0].result_line, answered_by(7));
        assert!(tabs[1].response.is_none(), "the user's own tab");
        assert_eq!(tabs[2].result_line, "Done");
    }
}
