//! Repeater tab groups and "Send group" (R-12).
//!
//! The model follows Burp's (burp.Zisp: name, colour, members; burp.Zfla
//! keeps a group's tabs side by side; burp.Zs1q picks the colour). Sending
//! follows burp.Zxnu: the three modes of burp.Zsmu, checked first against
//! the problems of burp.Zr4d (the group is refused with all of them), then
//! sent in sequence by burp.Zx_o over one connection or one connection per
//! request (send-group.html "Sending requests in sequence").

use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::net::{self, Shared, UpstreamConn};
use webprobe_support::hist::Timing;
use webprobe_support::io_traits::ResponseRead as _;

pub(crate) use crate::group_exchange::{
    Answer, ConnectError, finish_item, open_conn, prepare, unknown_host,
};
pub use crate::group_exchange::{GroupItem, GroupResult, SequenceEnd};

/// The number of group colours (burp.Zxpb GROUP_0 .. GROUP_14).
pub const GROUP_COLOURS: u8 = 15;

/// One Repeater tab group. `tabs` lists member tab ids; their order is the
/// order of the tabs in the tab bar.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepGroup {
    pub id: u64,
    pub name: String,
    /// burp.Zxpb id, 0..GROUP_COLOURS.
    pub colour: u8,
    pub tabs: Vec<u64>,
}

/// burp.Zs1q.ZF: the first colour no group uses; when all are taken, the
/// one after the last group's (burp.Zxpb.ZF wraps).
pub fn next_colour(groups: &[RepGroup]) -> u8 {
    (0..GROUP_COLOURS)
        .find(|c| !groups.iter().any(|g| g.colour == *c))
        .unwrap_or_else(|| groups.last().map_or(0, |g| (g.colour + 1) % GROUP_COLOURS))
}

/// burp.Zg52: Create is enabled with a non-blank name and at least one tab.
pub fn can_create(name: &str, tabs: &[u64]) -> bool {
    !name.trim().is_empty() && !tabs.is_empty()
}

/// The group `tab` belongs to (a tab is in at most one group).
pub fn group_of(groups: &[RepGroup], tab: u64) -> Option<&RepGroup> {
    groups.iter().find(|g| g.tabs.contains(&tab))
}

/// Create a group of `members` (tab ids, in any order): they leave any
/// group they were in, and move next to the first of them in the tab bar
/// (burp.Zfla.Zx). `order` is the tab bar (tab ids in order). Returns the
/// new group's id, None when [`can_create`] says no.
pub fn create_group(
    groups: &mut Vec<RepGroup>,
    order: &mut Vec<u64>,
    id: u64,
    name: &str,
    colour: u8,
    members: &[u64],
) -> Option<u64> {
    let members: Vec<u64> = order
        .iter()
        .copied()
        .filter(|t| members.contains(t))
        .collect();
    if !can_create(name, &members) {
        return None;
    }
    for g in groups.iter_mut() {
        g.tabs.retain(|t| !members.contains(t));
    }
    groups.retain(|g| !g.tabs.is_empty());
    groups.push(RepGroup {
        id,
        name: name.trim().to_string(),
        colour: colour % GROUP_COLOURS,
        tabs: members,
    });
    gather(groups, order, id);
    Some(id)
}

/// Add `tab` to group `group` (leaving its old group), placed after the
/// group's last tab.
pub fn add_to_group(groups: &mut Vec<RepGroup>, order: &mut Vec<u64>, group: u64, tab: u64) {
    if !order.contains(&tab) || !groups.iter().any(|g| g.id == group) {
        return;
    }
    if group_of(groups, tab).is_some_and(|g| g.id == group) {
        return;
    }
    remove_from_group(groups, tab);
    if let Some(g) = groups.iter_mut().find(|g| g.id == group) {
        g.tabs.push(tab);
    }
    gather(groups, order, group);
}

/// "Remove tab from group"; a group left without tabs is gone
/// (groups.html).
pub fn remove_from_group(groups: &mut Vec<RepGroup>, tab: u64) {
    for g in groups.iter_mut() {
        g.tabs.retain(|t| *t != tab);
    }
    groups.retain(|g| !g.tabs.is_empty());
}

/// "Ungroup tabs": the group goes, its tabs stay open.
pub fn ungroup(groups: &mut Vec<RepGroup>, group: u64) {
    groups.retain(|g| g.id != group);
}

/// "Close all tabs in group" (burp.Zio9; groups.html "Delete entire
/// group"): the group goes and its tab ids are returned for closing.
pub fn delete_group(groups: &mut Vec<RepGroup>, group: u64) -> Vec<u64> {
    let tabs = groups
        .iter()
        .find(|g| g.id == group)
        .map(|g| g.tabs.clone())
        .unwrap_or_default();
    ungroup(groups, group);
    tabs
}

/// Edit a group's name and colour (burp.Zu_x edit dialog). A blank name
/// is refused.
pub fn edit_group(groups: &mut [RepGroup], group: u64, name: &str, colour: u8) -> bool {
    match groups.iter_mut().find(|g| g.id == group) {
        Some(g) if !name.trim().is_empty() => {
            g.name = name.trim().to_string();
            g.colour = colour % GROUP_COLOURS;
            true
        }
        _ => false,
    }
}

/// Bring the tabs of `group` together in the tab bar at the place of its
/// first tab, keeping their relative order (burp.Zfla.Zx), and make the
/// member list follow the tab bar.
pub fn gather(groups: &mut [RepGroup], order: &mut Vec<u64>, group: u64) {
    let Some(g) = groups.iter_mut().find(|g| g.id == group) else {
        return;
    };
    // The group's place is where its FIRST member sits — a tab just added
    // to the group goes after its last member, it does not pull the group
    // to wherever that tab happened to be.
    let Some(at) = g
        .tabs
        .first()
        .and_then(|first| order.iter().position(|t| t == first))
        .or_else(|| order.iter().position(|t| g.tabs.contains(t)))
    else {
        return;
    };
    // Members in their place order first, then any not yet placed in the
    // order they were added.
    let mut members: Vec<u64> = order
        .iter()
        .copied()
        .filter(|t| g.tabs.contains(t))
        .collect();
    members.sort_by_key(|t| g.tabs.iter().position(|x| x == t));
    let before = order[..at].iter().filter(|t| !members.contains(t)).count();
    order.retain(|t| !members.contains(t));
    let at = before.min(order.len());
    order.splice(at..at, members.iter().copied());
    g.tabs = members;
}

/// Drop tabs that no longer exist and groups left empty; member lists
/// follow the tab bar order.
pub fn prune(groups: &mut Vec<RepGroup>, order: &[u64]) {
    for g in groups.iter_mut() {
        g.tabs = order
            .iter()
            .copied()
            .filter(|t| g.tabs.contains(t))
            .collect();
    }
    groups.retain(|g| !g.tabs.is_empty());
}

/// Groups as saved in a project: members are indices into the saved tab
/// list, because tab ids are fresh on every load.
pub fn to_project(groups: &[RepGroup], order: &[u64]) -> Vec<crate::project::ProjectRepeaterGroup> {
    groups
        .iter()
        .map(|g| crate::project::ProjectRepeaterGroup {
            name: g.name.clone(),
            colour: g.colour,
            tabs: g
                .tabs
                .iter()
                .filter_map(|t| order.iter().position(|o| o == t))
                .collect(),
        })
        .filter(|g| !g.tabs.is_empty())
        .collect()
}

/// Groups of a loaded project over the loaded tabs' fresh ids (`order`).
/// Indices out of range and tabs already in an earlier group are dropped.
pub fn from_project(
    saved: &[crate::project::ProjectRepeaterGroup],
    order: &[u64],
    mut next_id: impl FnMut() -> u64,
) -> Vec<RepGroup> {
    let mut out: Vec<RepGroup> = Vec::new();
    for s in saved {
        let mut tabs = Vec::new();
        for tab in s.tabs.iter().filter_map(|i| order.get(*i).copied()) {
            if group_of(&out, tab).is_none() && !tabs.contains(&tab) {
                tabs.push(tab);
            }
        }
        if !tabs.is_empty() && !s.name.trim().is_empty() {
            out.push(RepGroup {
                id: next_id(),
                name: s.name.clone(),
                colour: s.colour % GROUP_COLOURS,
                tabs,
            });
        }
    }
    out
}

// ---------------------------------------------------------------- sending

/// burp.Zsmu: how a group is sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupMode {
    /// SEND_ON_SINGLE_CONNECTION: "Send group in sequence (single connection)".
    SingleConnection,
    /// SEND_SEQUENCE: "Send group in sequence (separate connections)".
    Separate,
    /// SEND_PARALLEL: "Send group in parallel".
    Parallel,
}

impl GroupMode {
    pub fn label(self) -> &'static str {
        match self {
            GroupMode::SingleConnection => "Send group in sequence (single connection)",
            GroupMode::Separate => "Send group in sequence (separate connections)",
            GroupMode::Parallel => "Send group in parallel",
        }
    }
}

/// burp.Zr4d: why a group cannot be sent in a mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Problem {
    EmptyRequest,
    TargetMissing,
    WebSocketTab,
    ServiceMismatch,
    ProtocolMismatch,
    Http1KeepAlive,
    /// #1318: a tab set to WebProbe's HTTP/3 entry. A group's requests are
    /// synchronised on TCP connections, which HTTP/3 does not use.
    Http3Tab,
}

impl Problem {
    /// The explanation shown in the "Cannot send group" dialog (burp.Ze17).
    pub fn text(self) -> &'static str {
        match self {
            Problem::EmptyRequest => "There are empty tabs in this group",
            Problem::TargetMissing => {
                "You have not specified a target for one or more requests in this group"
            }
            Problem::WebSocketTab => "There are WebSocket tabs in this group",
            Problem::ServiceMismatch => {
                "The selected target is not the same for all requests in this group"
            }
            Problem::ProtocolMismatch => {
                "The selected protocol (HTTP/1 or HTTP/2) is not the same for all requests in this group"
            }
            Problem::Http1KeepAlive => {
                "HTTP/1 connection reuse is enabled for one or more requests in this group"
            }
            Problem::Http3Tab => "There are HTTP/3 tabs in this group",
        }
    }

    /// The modes it applies to (burp.Zr4d constructor lists).
    fn applies(self, mode: GroupMode) -> bool {
        use GroupMode::*;
        match self {
            Problem::EmptyRequest | Problem::WebSocketTab | Problem::Http3Tab => true,
            Problem::TargetMissing => mode == Separate,
            Problem::ServiceMismatch | Problem::ProtocolMismatch => mode != Separate,
            Problem::Http1KeepAlive => mode == Parallel,
        }
    }
}

/// burp.Zh87 / Zw1s: every problem that stops `items` being sent in
/// `mode`; empty = the group can go. `keep_alive`: the project's HTTP/1
/// keep-alive (Burp's per-request connection reuse).
pub fn validate(mode: GroupMode, items: &[GroupItem], keep_alive: bool) -> Vec<Problem> {
    let mut out = Vec::new();
    let mut add = |p: Problem, hit: bool| {
        if hit && p.applies(mode) && !out.contains(&p) {
            out.push(p);
        }
    };
    add(
        Problem::EmptyRequest,
        items
            .iter()
            .any(|i| !i.websocket && i.request.iter().all(u8::is_ascii_whitespace)),
    );
    add(
        Problem::TargetMissing,
        items
            .iter()
            .any(|i| i.host.trim().is_empty() || i.port == 0),
    );
    add(Problem::WebSocketTab, items.iter().any(|i| i.websocket));
    add(
        Problem::Http3Tab,
        items
            .iter()
            .any(|i| !i.websocket && is_http3_request(&i.request)),
    );
    let service = |i: &GroupItem| (i.host.to_ascii_lowercase(), i.port, i.https);
    add(
        Problem::ServiceMismatch,
        items.windows(2).any(|w| service(&w[0]) != service(&w[1])),
    );
    add(
        Problem::ProtocolMismatch,
        items.windows(2).any(|w| w[0].http2 != w[1].http2),
    );
    add(
        Problem::Http1KeepAlive,
        keep_alive && items.iter().any(|i| !i.http2),
    );
    out
}

/// Whether the request line's version is HTTP/3 (#1318).
fn is_http3_request(request: &[u8]) -> bool {
    let end = request
        .iter()
        .position(|&b| b == b'\n')
        .unwrap_or(request.len());
    String::from_utf8_lossy(&request[..end])
        .split_whitespace()
        .nth(2)
        .is_some_and(|v| v.eq_ignore_ascii_case("HTTP/3"))
}

fn http1_wire(shared: &Shared, item: &GroupItem, request: &[u8]) -> Vec<u8> {
    let req = net::as_http1(request).into_owned();
    let req = crate::util::origin_form(&req);
    if item.https {
        req.into_owned()
    } else {
        crate::upstream::absolute_form_request(
            &shared.upstream_for(&item.host),
            &req,
            &item.host,
            item.port,
        )
    }
}

/// h2 one-off send for separate-connections mode: one TLS connection,
/// one request, done.
fn h2_exchange(shared: &Shared, item: &GroupItem, req: &[u8]) -> Result<Answer, String> {
    let conn = open_conn(
        shared,
        &item.host,
        item.port,
        item.https,
        true,
        item.sni.as_deref(),
    )?;
    let timing = Timing::not_measured(conn.connection());
    let UpstreamConn::Tls(mut tls) = conn else {
        return Err("h2 group over cleartext is not supported".into());
    };
    let h2req =
        crate::h2::request_from_raw(req, "https").ok_or("h2: request without Host header")?;
    crate::h2::exchange(tls.as_mut(), &h2req, None).map(|resp| (resp, timing))
}

/// Keep the group's socket poisoned after any exchange error or incomplete framing.
/// A later item can report unavailability but must not reconnect or write again.
fn exchange_single(
    conn: &mut Option<Result<UpstreamConn, ConnectError>>,
    shared: &Shared,
    item: &GroupItem,
    wire: &[u8],
) -> Result<Answer, String> {
    let c = conn.get_or_insert_with(|| {
        open_conn(
            shared,
            &item.host,
            item.port,
            item.https,
            false,
            item.sni.as_deref(),
        )
    });
    let c = c.as_mut().map_err(|e| e.to_string())?;
    let (resp, reusable, timing) = match net::exchange(c, wire, None) {
        Ok(response) => response,
        Err(error) => {
            // A partial write or response has an unknown outcome.
            // Drop the socket; neither this item nor later items may
            // be replayed or sent on a potentially desynchronized stream.
            *conn = Some(Err(ConnectError::Poisoned));
            return Err(error);
        }
    };
    if !reusable || !net::response_headers_allow_reuse(&resp) {
        *conn = Some(Err(ConnectError::ServerClosed));
    }
    Ok((resp, timing))
}

/// Zr4d's ordered modes. Returns how it ended; per-item results go to
/// `on_item` with the item's position.
pub fn run_sequence(
    shared: &Shared,
    items: &[GroupItem],
    single_connection: bool,
    cancel: &AtomicBool,
    mut on_item: impl FnMut(usize, GroupResult),
) -> SequenceEnd {
    if single_connection && items.first().is_some_and(|i| i.http2 && i.https) {
        return crate::h2_group::run_single_connection(shared, items, cancel, on_item);
    }
    let _tool = net::tool_scope("Repeater");
    let mut conn: Option<Result<UpstreamConn, ConnectError>> = None;
    for (n, item) in items.iter().enumerate() {
        if cancel.load(Ordering::SeqCst) {
            return SequenceEnd::Cancelled(n);
        }
        let t0 = std::time::Instant::now();
        let ready = match prepare(shared, item) {
            Ok(ready) => ready,
            Err(mut not_sent) => {
                not_sent.elapsed = t0.elapsed();
                on_item(n, *not_sent);
                continue;
            }
        };
        let outcome = (|| {
            if item.http2 && item.https && !single_connection {
                return h2_exchange(shared, item, ready.request());
            }
            let wire = http1_wire(shared, item, ready.request());
            if single_connection {
                exchange_single(&mut conn, shared, item, &wire)
            } else {
                let mut c = open_conn(
                    shared,
                    &item.host,
                    item.port,
                    item.https,
                    false,
                    item.sni.as_deref(),
                )?;
                net::exchange(&mut c, &wire, None).map(|(r, _, timing)| (r, timing))
            }
        })();
        let unknown = outcome.as_ref().err().is_some_and(|e| unknown_host(e));
        let mut r = finish_item(shared, item, ready, outcome.map(|r| (r, None)));
        r.elapsed = t0.elapsed();
        on_item(n, r);
        if unknown {
            return SequenceEnd::UnknownHost(n);
        }
    }
    SequenceEnd::Completed
}

/// Zr4d's parallel mode ("single-packet attack"): every request goes out
/// on its own connection with all but the last byte, a barrier releases
/// the senders together, and the last bytes land as close to simultaneous
/// as the OS allows.
pub fn run_parallel(
    shared: &Shared,
    items: &[GroupItem],
    cancel: &AtomicBool,
    on_item: impl FnMut(usize, GroupResult) + Send,
) -> SequenceEnd {
    if items.first().is_some_and(|i| i.http2 && i.https) {
        return crate::h2_group::run_parallel_single_packet(shared, items, cancel, on_item);
    }
    if cancel.load(Ordering::SeqCst) {
        return SequenceEnd::Cancelled(0);
    }
    let _tool = net::tool_scope("Repeater");
    let n_items = items.len();
    let gate = std::sync::Arc::new(std::sync::Barrier::new(n_items));
    let arrival = std::sync::Arc::new(crate::sync::Mutex::new(Vec::new()));
    let on_item = crate::sync::Mutex::new(on_item);
    let on_item = &on_item;
    std::thread::scope(|s| {
        for (n, item) in items.iter().enumerate() {
            let gate = gate.clone();
            let arrival = arrival.clone();
            s.spawn(move || {
                let _tool = net::tool_scope("Repeater");
                let t0 = std::time::Instant::now();
                let ready = match prepare(shared, item) {
                    Ok(ready) => ready,
                    Err(mut not_sent) => {
                        // The others wait for everyone.
                        gate.wait();
                        not_sent.elapsed = t0.elapsed();
                        on_item.lock()(n, *not_sent);
                        return;
                    }
                };
                let outcome = (|| -> Result<Answer, String> {
                    let wire = http1_wire(shared, item, ready.request());
                    if ready.request().is_empty() {
                        // Like the connect/write failures below: arrive at
                        // the barrier before bailing, or the other senders
                        // wait on a barrier that can never release.
                        gate.wait();
                        return Err("empty request".into());
                    }
                    let mut conn = match open_conn(
                        shared,
                        &item.host,
                        item.port,
                        item.https,
                        false,
                        item.sni.as_deref(),
                    ) {
                        Ok(c) => c,
                        Err(e) => {
                            gate.wait();
                            return Err(e.to_string());
                        }
                    };
                    if wire.is_empty() {
                        gate.wait();
                        return Err("empty wire form".into());
                    }
                    let (prefix, last) = wire.split_at(wire.len() - 1);
                    if let Err(e) = conn.write_all(prefix).and_then(|()| conn.flush()) {
                        gate.wait();
                        return Err(format!("send: {e}"));
                    }
                    gate.wait();
                    conn.write_all(last)
                        .and_then(|()| conn.flush())
                        .map_err(|e| format!("send: {e}"))?;
                    let timing = Timing::not_measured(conn.connection());
                    let method = String::from_utf8_lossy(&wire)
                        .split(' ')
                        .next()
                        .unwrap_or_default()
                        .to_string();
                    let mut buffer = Vec::new();
                    let (resp, _) =
                        crate::codec::read_message(&mut conn, &mut buffer, &method, None)
                            .map_err(|e| format!("read: {e}"))?;
                    Ok((resp, timing))
                })();
                let at = {
                    let mut done = arrival.lock();
                    done.push(n);
                    done.len()
                };
                let mut r = finish_item(shared, item, ready, outcome.map(|resp| (resp, None)));
                r.arrival = Some((at, n_items));
                r.elapsed = t0.elapsed();
                on_item.lock()(n, r);
            });
        }
    });
    SequenceEnd::Completed
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read as _;

    fn group(id: u64, colour: u8, tabs: &[u64]) -> RepGroup {
        RepGroup {
            id,
            name: format!("g{id}"),
            colour,
            tabs: tabs.to_vec(),
        }
    }

    #[test]
    fn groups_gather_their_tabs_and_vanish_when_empty() {
        let mut order = vec![1, 2, 3, 4, 5];
        let mut groups = Vec::new();
        assert_eq!(
            create_group(&mut groups, &mut order, 10, "  ", 0, &[2, 4]),
            None,
            "blank name"
        );
        assert_eq!(
            create_group(&mut groups, &mut order, 10, "login", 0, &[]),
            None,
            "no tabs"
        );
        assert_eq!(
            create_group(&mut groups, &mut order, 10, " login ", 3, &[4, 2]),
            Some(10)
        );
        assert_eq!(
            order,
            vec![1, 2, 4, 3, 5],
            "members side by side at the first one's place"
        );
        assert_eq!(
            groups,
            vec![RepGroup {
                id: 10,
                name: "login".into(),
                colour: 3,
                tabs: vec![2, 4]
            }]
        );
        // A second group takes 5 and 1; 1 comes first in the bar.
        let colour = next_colour(&groups);
        create_group(&mut groups, &mut order, 11, "race", colour, &[5, 1]);
        assert_eq!(order, vec![1, 5, 2, 4, 3]);
        assert_eq!(groups[1].colour, 0, "first unused colour");
        // Moving tab 3 into "login" puts it after the group's last tab.
        add_to_group(&mut groups, &mut order, 10, 3);
        assert_eq!(order, vec![1, 5, 2, 4, 3]);
        assert_eq!(group_of(&groups, 3).map(|g| g.id), Some(10));
        // Moving 1 from "race" to "login": "race" keeps 5.
        add_to_group(&mut groups, &mut order, 10, 1);
        assert_eq!(group_of(&groups, 5).unwrap().tabs, vec![5]);
        assert_eq!(group_of(&groups, 1).unwrap().tabs, vec![2, 4, 3, 1]);
        assert_eq!(order, vec![5, 2, 4, 3, 1]);
        // Removing the last tab removes the group.
        remove_from_group(&mut groups, 5);
        assert!(groups.iter().all(|g| g.id != 11));
        assert!(edit_group(&mut groups, 10, "renamed", 20) && groups[0].colour == 5);
        assert!(!edit_group(&mut groups, 10, " ", 1));
        assert_eq!(delete_group(&mut groups, 10), vec![2, 4, 3, 1]);
        assert!(groups.is_empty());
        // Ungroup keeps the tabs (the caller closes nothing).
        let mut gs = vec![group(1, 0, &[1, 2])];
        ungroup(&mut gs, 1);
        assert!(gs.is_empty());
    }

    #[test]
    fn colours_follow_burps_choice() {
        assert_eq!(next_colour(&[]), 0);
        assert_eq!(next_colour(&[group(1, 0, &[1]), group(2, 2, &[2])]), 1);
        let all: Vec<RepGroup> = (0..GROUP_COLOURS)
            .map(|c| group(c as u64, c, &[c as u64]))
            .collect();
        assert_eq!(next_colour(&all), 0, "after GROUP_14 comes GROUP_0");
        let mut rot = all.clone();
        rot.push(group(99, 6, &[99]));
        assert_eq!(next_colour(&rot), 7, "the one after the last group's");
    }

    #[test]
    fn groups_survive_a_project_round_trip_by_tab_position() {
        let order = vec![7, 8, 9, 10];
        let groups = vec![group(1, 4, &[8, 10]), group(2, 14, &[9])];
        let saved = to_project(&groups, &order);
        let json = serde_json::to_string(&saved).unwrap();
        let back: Vec<crate::project::ProjectRepeaterGroup> = serde_json::from_str(&json).unwrap();
        // Fresh ids on load.
        let fresh = vec![21, 22, 23, 24];
        let mut next = 100;
        let loaded = from_project(&back, &fresh, || {
            next += 1;
            next
        });
        assert_eq!(
            loaded,
            vec![
                RepGroup {
                    id: 101,
                    name: "g1".into(),
                    colour: 4,
                    tabs: vec![22, 24]
                },
                RepGroup {
                    id: 102,
                    name: "g2".into(),
                    colour: 14,
                    tabs: vec![23]
                }
            ]
        );
        // An index past the end is dropped; a group left empty is not made.
        let bad = vec![crate::project::ProjectRepeaterGroup {
            name: "x".into(),
            colour: 1,
            tabs: vec![9],
        }];
        assert!(from_project(&bad, &fresh, || 1).is_empty());
        // A project written before groups loads without any.
        let old: crate::project::ProjectData = serde_json::from_str("{}").unwrap_or_default();
        assert!(old.repeater_groups.is_empty());
    }

    fn item(tab: u64, host: &str, port: u16, req: &str) -> GroupItem {
        GroupItem {
            tab,
            host: host.into(),
            port,
            https: false,
            request: req.as_bytes().to_vec(),
            http2: false,
            websocket: false,
            sni: None,
            update_content_length: true,
        }
    }

    #[test]
    fn validation_follows_zr4d_per_mode() {
        use GroupMode::*;
        let a = item(1, "h", 80, "GET / HTTP/1.1\r\nHost: h\r\n\r\n");
        let mut b = a.clone();
        b.port = 81;
        let ok = [a.clone(), a.clone()];
        for m in [SingleConnection, Separate, Parallel] {
            assert!(validate(m, &ok, false).is_empty(), "{m:?}");
        }
        assert_eq!(validate(Parallel, &ok, true), vec![Problem::Http1KeepAlive]);
        assert!(
            validate(Separate, &ok, true).is_empty()
                && validate(SingleConnection, &ok, true).is_empty()
        );
        let mixed = [a.clone(), b];
        assert_eq!(
            validate(SingleConnection, &mixed, false),
            vec![Problem::ServiceMismatch]
        );
        assert_eq!(
            validate(Parallel, &mixed, false),
            vec![Problem::ServiceMismatch]
        );
        assert!(
            validate(Separate, &mixed, false).is_empty(),
            "separate connections may go to different targets"
        );
        let mut h2 = a.clone();
        h2.http2 = true;
        assert_eq!(
            validate(SingleConnection, &[a.clone(), h2.clone()], false),
            vec![Problem::ProtocolMismatch]
        );
        assert!(
            validate(Parallel, &[h2.clone(), h2], true).is_empty(),
            "keep-alive is an HTTP/1 matter"
        );
        let mut empty = a.clone();
        empty.request = b" \r\n".to_vec();
        let mut ws = a.clone();
        ws.websocket = true;
        let mut no_target = a.clone();
        no_target.host.clear();
        assert_eq!(
            validate(
                Separate,
                &[empty.clone(), ws.clone(), no_target.clone()],
                false
            ),
            vec![
                Problem::EmptyRequest,
                Problem::TargetMissing,
                Problem::WebSocketTab
            ]
        );
        // TARGET_MISSING is a Separate-mode problem only (Zr4d); the others
        // see a service mismatch instead.
        // #1318: an HTTP/3 tab cannot go in a group, in any mode.
        let mut h3 = a.clone();
        h3.request = b"GET / HTTP/3\r\nHost: x\r\n\r\n".to_vec();
        for mode in [Separate, SingleConnection, Parallel] {
            assert!(
                validate(mode, &[a.clone(), h3.clone()], false).contains(&Problem::Http3Tab),
                "{mode:?}"
            );
        }
        assert!(!validate(Separate, std::slice::from_ref(&a), false).contains(&Problem::Http3Tab));
        assert_eq!(
            validate(Parallel, &[a, no_target], false),
            vec![Problem::ServiceMismatch]
        );
        assert_eq!(
            Problem::Http1KeepAlive.text(),
            "HTTP/1 connection reuse is enabled for one or more requests in this group"
        );
    }

    type LabLog = std::sync::Arc<crate::sync::Mutex<Vec<(usize, String)>>>;

    /// A lab recording (connection index, request line) for each request,
    /// answering keep-alive.
    fn h1_lab() -> (u16, LabLog) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let log = std::sync::Arc::new(crate::sync::Mutex::new(Vec::new()));
        let seen = log.clone();
        std::thread::spawn(move || {
            for (idx, s) in l.incoming().flatten().enumerate() {
                let seen = seen.clone();
                std::thread::spawn(move || {
                    let mut s = s;
                    s.set_read_timeout(Some(std::time::Duration::from_secs(10)))
                        .ok();
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    loop {
                        while let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head: Vec<u8> = buf.drain(..end + 4).collect();
                            let line = String::from_utf8_lossy(&head)
                                .lines()
                                .next()
                                .unwrap_or("")
                                .to_string();
                            let body = format!("conn{idx} {line}");
                            seen.lock().push((idx, line));
                            let _ = s.write_all(
                                format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                                    body.len()
                                )
                                .as_bytes(),
                            );
                        }
                        match s.read(&mut chunk) {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                });
            }
        });
        (port, log)
    }

    /// R-12 parallel (single-packet attack) over HTTP/1: the lab logs the
    /// moment each connection has all but the request's last byte
    /// (Prefix) and the moment the last byte lands (Last). The client's
    /// barrier puts every prefix on the wire before any last byte; the
    /// lab mirrors it with a barrier of its own — it accepts every
    /// connection, reads every prefix, and only then reads the last
    /// bytes — so the observation does not depend on how the OS schedules
    /// forty threads. Each connection still proves its request completed
    /// only once its last byte arrived.
    #[test]
    fn parallel_last_byte_synchronizes_twenty_senders() {
        const SENDERS: usize = 20;
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let events = std::sync::Arc::new(crate::sync::Mutex::new(Vec::new()));
        let seen = events.clone();
        std::thread::spawn(move || {
            // Accept every connection before any reading starts: a
            // connection still in the backlog already holds its prefix,
            // and reading must not start ahead of it.
            let mut accepted = Vec::new();
            while accepted.len() < SENDERS {
                match l.accept() {
                    Ok((s, _)) => accepted.push(s),
                    Err(_) => return,
                }
            }
            let gate = std::sync::Arc::new(std::sync::Barrier::new(SENDERS));
            for s in accepted {
                let seen = seen.clone();
                let gate = gate.clone();
                std::thread::spawn(move || {
                    let mut s = s;
                    s.set_read_timeout(Some(std::time::Duration::from_secs(15)))
                        .ok();
                    let mut buf = Vec::new();
                    let mut byte = [0u8; 1];
                    // Phase one: read up to the request's last-but-one
                    // byte (a bare GET ends in \r\n\r\n, so the prefix
                    // ends in \r\n\r).
                    loop {
                        match s.read(&mut byte) {
                            Ok(0) | Err(_) => return,
                            Ok(_) => {
                                buf.push(byte[0]);
                                if buf.len() >= 3 && &buf[buf.len() - 3..] == b"\r\n\r" {
                                    break;
                                }
                            }
                        }
                    }
                    seen.lock().push("prefix");
                    // Every prefix is in: now the last bytes may come.
                    gate.wait();
                    if let Ok(1) = s.read(&mut byte) {
                        seen.lock().push("last");
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                    }
                });
            }
        });
        let shared = crate::net::Shared::new();
        let cancel = AtomicBool::new(false);
        let items: Vec<GroupItem> = (0..20)
            .map(|i| GroupItem {
                tab: i as u64,
                host: "127.0.0.1".into(),
                port,
                https: false,
                request: format!(
                    "GET /race/{i} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
                )
                .into_bytes(),
                http2: false,
                websocket: false,
                sni: None,
                update_content_length: true,
            })
            .collect();
        let got = std::sync::Arc::new(crate::sync::Mutex::new(Vec::new()));
        let keep = got.clone();
        let end = run_parallel(&shared, &items, &cancel, move |n, r| {
            keep.lock().push((n, r))
        });
        assert_eq!(end, SequenceEnd::Completed);
        let got = got.lock();
        assert_eq!(got.len(), 20);
        assert!(
            got.iter()
                .all(|(_, r)| r.error.is_none() && r.response.is_some())
        );
        assert!(
            got.iter()
                .all(|(_, r)| r.arrival.is_some_and(|(_, total)| total == 20))
        );
        let ev = events.lock();
        assert_eq!(ev.iter().filter(|e| **e == "prefix").count(), 20, "{ev:?}");
        assert_eq!(ev.iter().filter(|e| **e == "last").count(), 20, "{ev:?}");
        let last_prefix = ev.iter().rposition(|e| *e == "prefix").unwrap();
        let first_last = ev.iter().position(|e| *e == "last").unwrap();
        assert!(
            last_prefix < first_last,
            "every prefix must land before the first last byte: {ev:?}"
        );
    }

    /// One sender that cannot connect must not leave the others waiting
    /// on the prefix barrier forever: the group completes, with the
    /// failed tab carrying its error.
    #[test]
    fn parallel_sender_error_releases_the_barrier() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            while let Ok((mut s, _)) = l.accept() {
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    use std::io::Read as _;
                    s.set_read_timeout(Some(std::time::Duration::from_secs(10)))
                        .ok();
                    let mut got = 0;
                    while got < buf.len() {
                        match s.read(&mut buf[got..]) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                got += n;
                                if buf[..got].ends_with(b"\r\n\r\n") {
                                    break;
                                }
                            }
                        }
                    }
                    use std::io::Write as _;
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                });
            }
        });
        let shared = crate::net::Shared::new();
        let cancel = AtomicBool::new(false);
        let good = GroupItem {
            tab: 0,
            host: "127.0.0.1".into(),
            port,
            https: false,
            request: get("/ok", port).into_bytes(),
            http2: false,
            websocket: false,
            sni: None,
            update_content_length: true,
        };
        // Nothing listens on this port: the connect fails fast.
        let bad_port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let bad = GroupItem {
            tab: 1,
            host: "127.0.0.1".into(),
            port: bad_port,
            https: false,
            request: get("/bad", bad_port).into_bytes(),
            http2: false,
            websocket: false,
            sni: None,
            update_content_length: true,
        };
        let got = std::sync::Arc::new(crate::sync::Mutex::new(Vec::new()));
        let keep = got.clone();
        let end = run_parallel(&shared, &[good, bad], &cancel, move |n, r| {
            keep.lock().push((n, r))
        });
        assert_eq!(end, SequenceEnd::Completed);
        let got = got.lock();
        assert_eq!(got.len(), 2);
        assert!(
            got.iter()
                .find(|(n, _)| *n == 0)
                .is_some_and(|(_, r)| r.error.is_none() && r.response.is_some())
        );
        assert!(
            got.iter()
                .find(|(n, _)| *n == 1)
                .is_some_and(|(_, r)| r.error.is_some())
        );
    }

    fn get(path: &str, port: u16) -> String {
        format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
    }

    #[test]
    fn sequence_on_one_connection_and_on_separate_ones() {
        let shared = Shared::new();
        let (port, log) = h1_lab();
        let items: Vec<GroupItem> = ["/a", "/b", "/c"]
            .iter()
            .enumerate()
            .map(|(i, p)| item(i as u64, "127.0.0.1", port, &get(p, port)))
            .collect();
        let cancel = AtomicBool::new(false);
        let mut got = Vec::new();
        // Keep-alive off for the project: the single connection still
        // carries all three (the request is sent as written).
        assert_eq!(
            run_sequence(&shared, &items, true, &cancel, |n, r| got.push((n, r))),
            SequenceEnd::Completed
        );
        assert_eq!(
            log.lock().clone(),
            vec![
                (0, "GET /a HTTP/1.1".into()),
                (0, "GET /b HTTP/1.1".into()),
                (0, "GET /c HTTP/1.1".into())
            ]
        );
        let bodies: Vec<String> = got
            .iter()
            .map(|(_, r)| {
                String::from_utf8_lossy(r.response.as_deref().unwrap())
                    .rsplit("\r\n\r\n")
                    .next()
                    .unwrap()
                    .to_string()
            })
            .collect();
        assert_eq!(
            bodies,
            vec![
                "conn0 GET /a HTTP/1.1",
                "conn0 GET /b HTTP/1.1",
                "conn0 GET /c HTTP/1.1"
            ]
        );
        assert_eq!(
            got.iter().map(|(n, _)| *n).collect::<Vec<_>>(),
            vec![0, 1, 2]
        );
        log.lock().clear();
        assert_eq!(
            run_sequence(&shared, &items, false, &cancel, |_, _| {}),
            SequenceEnd::Completed
        );
        let conns: Vec<usize> = log.lock().iter().map(|(c, _)| *c).collect();
        assert_eq!(conns, vec![1, 2, 3], "a new connection per request");
        // #2423: the Logger says which requests shared one, and with whom.
        let mut rows = net::logger_rows(&shared);
        rows.sort_by_key(|r| r.id);
        let numbers: Vec<u32> = rows.iter().map(|r| r.connection().unwrap()).collect();
        assert_eq!(numbers.len(), 6);
        assert!(numbers[..3].iter().all(|n| *n == numbers[0]), "{numbers:?}");
        let apart: std::collections::BTreeSet<u32> = numbers[2..].iter().copied().collect();
        assert_eq!(apart.len(), 4, "{numbers:?}");
        assert!(rows.iter().all(|r| r.address() == "127.0.0.1"));
    }

    /// #34: a group item's connection failures are typed and read as they
    /// always did; an unknown host is still recognised from the text.
    #[test]
    fn group_connect_errors_are_typed_and_keep_their_text() {
        let texts = [
            (
                ConnectError::TlsName {
                    host: "h".into(),
                    reason: "bad".into(),
                },
                "invalid upstream TLS name h: bad",
            ),
            (
                ConnectError::TlsConfig("x".into()),
                "configure upstream TLS: x",
            ),
            (ConnectError::Handshake("y".into()), "TLS handshake: y"),
            (
                ConnectError::NoHttp2,
                "the server did not agree to HTTP/2 (ALPN); switch the request to HTTP/1",
            ),
            (
                ConnectError::Poisoned,
                "the group's connection is unavailable after an exchange error",
            ),
            (
                ConnectError::ServerClosed,
                "the server closed the group's connection",
            ),
        ];
        for (error, text) in texts {
            assert_eq!(error.to_string(), text);
            assert_eq!(String::from(error), text);
        }
        // Nothing listens: the error is the upstream one, with its text.
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = closed.local_addr().unwrap().port();
        drop(closed);
        let shared = Shared::new();
        let error = open_conn(&shared, "127.0.0.1", port, false, false, None)
            .err()
            .expect("refused");
        assert!(matches!(error, ConnectError::Upstream(_)), "{error:?}");
        assert!(!unknown_host(&error.to_string()));
        // A name that does not resolve is an unknown host.
        let error = open_conn(&shared, "no-such-host.invalid", 80, false, false, None)
            .err()
            .expect("unresolvable");
        assert!(
            matches!(error, ConnectError::Upstream(_)) && unknown_host(&error.to_string()),
            "{error:?}"
        );
    }

    #[test]
    fn a_group_send_expands_tags_only_with_repeaters_switch_on() {
        let shared = Shared::in_memory();
        let (port, log) = h1_lab();
        let tagged =
            format!("GET /<@rot13>abc</@rot13> HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        let items = vec![item(1, "127.0.0.1", port, &tagged)];
        let cancel = AtomicBool::new(false);
        let mut sent = Vec::new();
        for on in [false, true] {
            let mut settings = crate::tool_settings::get(&shared);
            settings.repeater_expand_tags = on;
            crate::tool_settings::set(&shared, settings);
            run_sequence(&shared, &items, false, &cancel, |_, r| sent.push(r.sent));
        }
        assert!(sent[0].starts_with(b"GET /<@rot13>abc</@rot13> "));
        assert!(sent[1].starts_with(b"GET /nop "));
        // The same words in a tab they came into with traffic are text.
        crate::conversion_tags::traffic::came_with_traffic(&shared, 9, tagged.as_bytes());
        let items = vec![item(9, "127.0.0.1", port, &tagged)];
        run_sequence(&shared, &items, false, &cancel, |_, r| sent.push(r.sent));
        assert!(sent[2].starts_with(b"GET /<@rot13>abc</@rot13> "));
        assert!(
            log.lock().iter().any(|(_, l)| l == "GET /nop HTTP/1.1"),
            "{:?}",
            log.lock()
        );
    }

    #[test]
    fn unknown_host_stops_the_sequence_other_errors_do_not() {
        let shared = Shared::new();
        let (port, log) = h1_lab();
        // A refused connection is recorded and the sequence goes on.
        let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_port = dead.local_addr().unwrap().port();
        drop(dead);
        let items = vec![
            item(1, "127.0.0.1", dead_port, &get("/x", dead_port)),
            item(2, "127.0.0.1", port, &get("/y", port)),
        ];
        let cancel = AtomicBool::new(false);
        let mut got = Vec::new();
        assert_eq!(
            run_sequence(&shared, &items, false, &cancel, |n, r| got
                .push((n, r.error.is_some()))),
            SequenceEnd::Completed
        );
        assert_eq!(got, vec![(0, true), (1, false)]);
        // An unknown host stops it: tab 2 is never sent.
        let items = vec![
            item(
                1,
                "no-such-host.invalid",
                80,
                "GET / HTTP/1.1\r\nHost: no-such-host.invalid\r\n\r\n",
            ),
            item(2, "127.0.0.1", port, &get("/z", port)),
        ];
        log.lock().clear();
        let mut got = Vec::new();
        assert_eq!(
            run_sequence(&shared, &items, false, &cancel, |n, r| got
                .push((n, r.error))),
            SequenceEnd::UnknownHost(0)
        );
        assert_eq!(got.len(), 1);
        assert!(log.lock().is_empty());
        // Cancelled after the first response: the second never goes out.
        let items = vec![
            item(1, "127.0.0.1", port, &get("/p", port)),
            item(2, "127.0.0.1", port, &get("/q", port)),
        ];
        let cancel = AtomicBool::new(false);
        let end = run_sequence(&shared, &items, true, &cancel, |_, _| {
            cancel.store(true, Ordering::SeqCst)
        });
        assert_eq!(end, SequenceEnd::Cancelled(1));
        assert_eq!(
            log.lock()
                .iter()
                .map(|(_, l)| l.as_str())
                .collect::<Vec<_>>(),
            vec!["GET /p HTTP/1.1"]
        );
    }
}

#[cfg(test)]
#[path = "send_group_regression_tests.rs"]
mod regression_tests;
