//! Target > Site map: what was found but never requested. Burp lists such
//! items in the Contents table with a request made from their address; here
//! they stand in a list under it, with the same request to send on.

use crate::site_map::{Found, ItemKey, Items, SiteContents, origin_host, service_of};
use crate::site_rows::SiteRows;
use crate::{net, theme};
use egui::{RichText, Ui};
use std::sync::Arc;

/// A tree node: its origin and path.
type Node = (String, String);

/// The list under one Contents table.
#[derive(Default)]
pub struct LinkList {
    /// The selected link and its request, while it is what the views show.
    picked: Option<(Found, net::HistRow)>,
    /// Another tree node was selected: its first item is to be shown.
    node_changed: bool,
    /// The node's links, as places among the contents', and what they were
    /// made from.
    places: Vec<usize>,
    of: Option<(u64, Node)>,
}

/// The menu of a found item: the commands that need no response.
const MENU: &[(&str, &str)] = &[
    ("Add to scope", "scope"),
    ("", ""),
    ("Scan", "scan"),
    ("", ""),
    ("Send to Intruder", "intruder"),
    ("Send to Repeater", "repeater"),
    ("Send to Comparer (request)", "cmp_req"),
    ("Send to Decoder", "decoder"),
    ("Send to Organizer", "organizer"),
    ("", ""),
    ("Copy URL", "copy_url"),
];

/// The request a browser would open `path` of `origin` with.
pub fn request_of(origin: &str, path: &str) -> Option<net::HistEntry> {
    let (https, port) = service_of(origin)?;
    let path = path.split('#').next().unwrap_or_default();
    // A path a page wrote with a space or a line break in it is one line.
    let path: String = (path.chars())
        .map(|c| match c {
            c if c.is_ascii_control() || c == ' ' => format!("%{:02X}", c as u32),
            c => c.to_string(),
        })
        .collect();
    let path = if path.starts_with('/') {
        path
    } else {
        format!("/{path}")
    };
    let (_, request) = webprobe_core::param_discovery::request_for_url(&format!("{origin}{path}"))?;
    let host = origin_host(origin);
    Some(crate::view_menu::exchange(
        host, port, https, &request, None,
    ))
}

/// The request for what was found: a form's own, with the page's values.
fn request_for(item: &Found) -> Option<net::HistEntry> {
    let Some(request) = &item.form else {
        return request_of(&item.origin, &item.path);
    };
    let (https, port) = service_of(&item.origin)?;
    let host = origin_host(&item.origin);
    let request = request.as_bytes();
    Some(crate::view_menu::exchange(host, port, https, request, None))
}

impl LinkList {
    /// To be called with the node of the tree before and after its drawing.
    pub fn node_picked(&mut self, before: &Option<Node>, now: &Option<Node>) {
        if before != now {
            self.node_changed = true;
            self.picked = None;
        }
    }

    /// The request of the selected link.
    pub fn shown(&self) -> Option<net::HistRow> {
        self.picked.as_ref().map(|(_, entry)| entry.clone())
    }

    /// A row of the Contents table was selected.
    pub fn leave(&mut self) {
        self.picked = None;
    }

    fn pick(&mut self, item: &Found) {
        self.picked = request_for(item).map(|e| (item.clone(), Arc::new(e)));
    }

    /// Read which links the node has. When the node was just selected and its
    /// rows are there, `entry` becomes the item to show: the newest at the
    /// node itself, else the table's first, else what was found there.
    pub fn follow(
        &mut self,
        contents: &SiteContents,
        node: &Option<Node>,
        rows: &SiteRows,
        rows_are_current: bool,
        items: &Items,
        entry: &mut Option<ItemKey>,
    ) {
        let Some((origin, prefix)) = node else {
            self.places.clear();
            self.of = None;
            return;
        };
        let of = Some((contents.version, (origin.clone(), prefix.clone())));
        if self.of != of {
            self.places = contents.unrequested(origin, prefix);
            self.of = of;
        }
        if !(self.node_changed && rows_are_current) {
            return;
        }
        self.node_changed = false;
        *entry = first_item(rows, items, prefix);
        if entry.is_none()
            && let Some(link) = self.places.first().and_then(|at| contents.links.get(*at))
        {
            self.pick(link);
        }
    }

    /// The height the list takes from a table of `rows` rows: none without a
    /// link, all of it without a row.
    pub fn height(&self, rows: usize, ui: &Ui) -> f32 {
        let all = ui.available_height();
        match (self.places.len(), rows) {
            (0, _) => 0.0,
            (_, 0) => all,
            (links, _) => (links as f32 * 19.0 + 32.0).min(all * 0.4),
        }
    }

    /// The list; a command picked in a row's menu is returned with the
    /// request it is for.
    pub fn show(
        &mut self,
        ui: &mut Ui,
        id: &str,
        contents: &SiteContents,
    ) -> Option<(net::HistEntry, &'static str)> {
        let mut command = None;
        let mut picked = None;
        let count = self.places.len();
        let title =
            webprobe_core::util::plurals(format!("Found but not requested: {count} item(s)"));
        ui.spacing_mut().item_spacing.y = 1.0;
        ui.label(RichText::new(title).size(12.0).color(theme::ink_dim()));
        egui::ScrollArea::vertical()
            .id_salt(id)
            .auto_shrink([false, false])
            .min_scrolled_height(0.0)
            .show_rows(ui, 18.0, count, |ui, range| {
                for at in self.places.get(range).unwrap_or_default() {
                    let Some(link) = contents.links.get(*at) else {
                        continue;
                    };
                    let text = RichText::new(format!("{}  {}", link.method(), link.url()))
                        .size(12.5)
                        .color(theme::ink_hint());
                    let selected = self.picked.as_ref().is_some_and(|(l, _)| l == link);
                    let row = ui.selectable_label(selected, text);
                    if row.clicked() || row.secondary_clicked() {
                        picked = Some(link.clone());
                    }
                    row.context_menu(|ui| {
                        ui.set_min_width(220.0);
                        for &(label, cmd) in MENU {
                            if label.is_empty() {
                                ui.separator();
                            } else if ui.button(label).clicked() {
                                command = Some((link.clone(), cmd));
                                ui.close();
                            }
                        }
                    });
                }
            });
        if let Some(link) = picked {
            self.pick(&link);
        }
        let (item, cmd) = command?;
        if cmd == "copy_url" {
            ui.ctx().copy_text(item.url());
            return None;
        }
        Some((request_for(&item)?, cmd))
    }
}

/// The item a click on a tree node shows: the newest at the node itself, else
/// the first of the table.
fn first_item(rows: &SiteRows, items: &Items, prefix: &str) -> Option<ItemKey> {
    // A longer table is not gone through in a frame.
    let few = rows.rows.len() <= crate::background_view::FRAME_ROWS;
    let at_node = |key: &ItemKey| {
        let row = items.row(*key);
        row.is_some_and(|e| {
            let path = net::Listed::path(&e);
            path.split(['?', '#']).next() == Some(prefix)
        })
    };
    let keys = rows.rows.iter().map(|r| r.key);
    let newest = few.then(|| keys.clone().filter(at_node).max_by_key(|key| key.1));
    newest
        .flatten()
        .or_else(|| rows.rows.first().map(|r| r.key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::background_view::Stop;
    use crate::site_map::SiteFilter;
    use crate::site_rows::Shown;

    #[test]
    fn a_found_item_has_a_request_that_is_one_line() {
        let e = request_of("https://a.test:8443", "/x y\r\nEvil: 1?q=1#top").unwrap();
        assert_eq!((e.host.as_str(), e.port, e.https), ("a.test", 8443, true));
        assert_eq!(e.path, "/x%20y%0D%0AEvil:%201?q=1");
        let text = String::from_utf8_lossy(&e.req_raw).into_owned();
        assert!(
            text.starts_with("GET /x%20y%0D%0AEvil:%201?q=1 HTTP/1.1\r\nHost: a.test:8443\r\n")
        );
        assert!(e.resp_raw.is_none());
    }

    /// A click on a node shows its item; one that was only found shows the
    /// request for it, and leaves the list once it was requested.
    #[test]
    fn a_node_shows_its_item_or_the_request_of_what_was_found() {
        let shared = net::Shared::in_memory();
        let row = |id: u64, path: &str| net::HistEntry {
            id,
            host: "a.test".into(),
            port: 80,
            method: "GET".into(),
            path: path.into(),
            status: "200".into(),
            ..Default::default()
        };
        for (id, path) in [(1, "/shop/list"), (2, "/shop/"), (3, "/shop/item?id=1")] {
            shared.history.push(row(id, path));
        }
        for path in ["/shop/item?id=3", "/admin/"] {
            let link = ("http://a.test".to_string(), path.to_string());
            shared.crawl.links.lock().insert(link);
        }
        let mut contents = SiteContents::default();
        contents.follow(&shared, &SiteFilter::default(), &|_| true);
        let mut list = LinkList::default();
        let mut before = None;
        let mut pick = |contents: &SiteContents, list: &mut LinkList, path: &str| {
            let node = Some(("http://a.test".to_string(), path.to_string()));
            let shown = Shown {
                origin: "http://a.test".into(),
                prefix: path.into(),
                sort_col: usize::MAX,
                sort_asc: false,
            };
            let items = Items::of(&shared);
            let rows = SiteRows::new(shown, contents, &items, &Stop::default());
            let mut entry = None;
            list.node_picked(&before, &node);
            list.follow(contents, &node, &rows, true, &items, &mut entry);
            before = node;
            entry
        };
        assert_eq!(pick(&contents, &mut list, "/shop/"), Some((false, 2)));
        assert_eq!(list.places.len(), 1, "item?id=3");
        assert!(list.shown().is_none());
        assert_eq!(pick(&contents, &mut list, "/shop/item"), Some((false, 3)));
        assert_eq!(pick(&contents, &mut list, "/admin/"), None);
        assert_eq!(list.shown().unwrap().path, "/admin/");
        shared.history.push(row(4, "/admin/"));
        contents.follow(&shared, &SiteFilter::default(), &|_| true);
        assert_eq!(pick(&contents, &mut list, "/admin/"), None, "the same node");
        assert!(list.places.is_empty(), "it was requested");
        // A form stays until it is submitted: its address may be a page too.
        shared.crawl.forms.lock().add(net::FoundForm {
            origin: "http://a.test".into(),
            path: "/admin/".into(),
            fields: vec!["name".into()],
            request: "POST /admin/ HTTP/1.1\r\nHost: a.test\r\n\r\nname=x".into(),
        });
        contents.follow(&shared, &SiteFilter::default(), &|_| true);
        pick(&contents, &mut list, "/admin/");
        let form = &contents.links[list.places[0]];
        assert_eq!((form.method(), list.places.len()), ("POST", 1));
        let request = request_for(form).unwrap();
        assert_eq!(request.method, "POST");
        assert!(request.req_raw.ends_with(b"\r\n\r\nname=x") && request.resp_raw.is_none());
        shared.history.push(net::HistEntry {
            method: "POST".into(),
            ..row(5, "/admin/")
        });
        contents.follow(&shared, &SiteFilter::default(), &|_| true);
        pick(&contents, &mut list, "/admin/");
        assert!(list.places.is_empty(), "it was submitted");
    }
}
