//! The Undo of a delete: the toast that says what went holds it while it is
//! shown, and pressing Undo puts it back where it was (#1700, #1874).
//!
//! Deletes of files on disk ask first instead ([`crate::confirm`]).

use std::collections::HashSet;

use webprobe_core::history::{ProxyHistory, Row};
use webprobe_core::net::FoundForm;
use webprobe_core::util::plurals;

use crate::App;
use crate::feedback::{Level, toast};
use crate::organizer::OrganizerItem;
use crate::scan::ScanIssue;

/// Names the toast action that undoes a delete.
pub(crate) const UNDO_DELETE: &str = "undo_delete";

/// Rows or issues with the index each one had.
type Placed<T> = Vec<(usize, T)>;

/// What a delete took out.
enum Deleted {
    Rows {
        history: Placed<Row>,
        /// The site map's crawler items, which have their own store.
        crawl: Placed<Row>,
        /// Paths the site map knew from links alone: (origin, path).
        links: Vec<(String, String)>,
        /// Likewise, forms.
        forms: Vec<FoundForm>,
    },
    Issues(Placed<ScanIssue>),
    /// In the order they were taken out.
    Organizer(Placed<OrganizerItem>),
}

fn offer(app: &mut App, text: String, deleted: Deleted) {
    app.shell
        .toasts
        .push_action(Level::Success, text, "Undo", UNDO_DELETE, deleted);
}

fn rows_changed(app: &mut App) {
    app.hist.cache.invalidate();
    app.target.site_cache.invalidate();
}

/// Delete the history rows `ids` and the crawler's items `crawl_ids`.
/// Returns how many rows went.
pub(crate) fn delete_rows(app: &mut App, ids: &[u64], crawl_ids: &[u64]) -> usize {
    let take = |store: &ProxyHistory, ids: &[u64]| {
        let ids: HashSet<u64> = ids.iter().copied().collect();
        if ids.is_empty() {
            return Vec::new();
        }
        store.remove_where(|row| ids.contains(&row.id))
    };
    let history = take(&app.shared.history, ids);
    let crawl = take(&app.shared.crawl.items, crawl_ids);
    offer_rows(app, history, crawl, Vec::new(), Vec::new())
}

/// Delete the part of the site map that `row` and `link` (origin, path)
/// select. Returns how many rows went.
pub(crate) fn delete_branch(
    app: &mut App,
    row: impl Fn(&Row) -> bool,
    link: impl Fn(&str, &str) -> bool,
) -> usize {
    let history = app.shared.history.remove_where(&row);
    let crawl = app.shared.crawl.items.remove_where(&row);
    let links = {
        let mut links = app.shared.crawl.links.lock();
        let gone: Vec<_> = links.iter().filter(|(o, p)| link(o, p)).cloned().collect();
        for one in &gone {
            links.remove(one);
        }
        gone
    };
    let forms = app.shared.crawl.forms.lock().take(link);
    offer_rows(app, history, crawl, links, forms)
}

fn offer_rows(
    app: &mut App,
    history: Placed<Row>,
    crawl: Placed<Row>,
    links: Vec<(String, String)>,
    forms: Vec<FoundForm>,
) -> usize {
    let n = history.len() + crawl.len();
    let found = links.len() + forms.len();
    if n == 0 && found == 0 {
        return 0;
    }
    rows_changed(app);
    let text = if n == 0 {
        plurals(format!("Deleted {found} found item(s)"))
    } else {
        plurals(format!("Deleted {n} item(s)"))
    };
    let deleted = Deleted::Rows {
        history,
        crawl,
        links,
        forms,
    };
    offer(app, text, deleted);
    n
}

/// Delete the issues `gone` selects, which Burp's Audit log records (#1336
/// item 5). Returns how many went.
pub(crate) fn delete_issues(app: &mut App, gone: impl Fn(&ScanIssue) -> bool) -> usize {
    let mut removed: Placed<ScanIssue> = Vec::new();
    {
        let mut issues = app.shared.issues.lock();
        if !issues.iter().any(&gone) {
            return 0;
        }
        let mut at = 0;
        issues.retain(|issue| {
            let goes = gone(issue);
            if goes {
                removed.push((at, issue.clone()));
            }
            at += 1;
            !goes
        });
    }
    let list: Vec<ScanIssue> = removed.iter().map(|(_, issue)| issue.clone()).collect();
    crate::scan::audit_log_note_deleted(&app.shared, &list);
    webprobe_core::ext_host::issues_removed(&app.shared, &list);
    let n = removed.len();
    offer(
        app,
        plurals(format!("Deleted {n} issue(s)")),
        Deleted::Issues(removed),
    );
    n
}

/// Delete Organizer items, and show them no longer.
pub(crate) fn delete_organizer_items(app: &mut App, ids: &[u64]) {
    if app.org.sel.is_some_and(|id| ids.contains(&id)) {
        app.org.sel = None;
    }
    let taken: Placed<OrganizerItem> = {
        let organizer = app.shared.organizer();
        let mut organizer = organizer.lock();
        ids.iter().filter_map(|id| organizer.take(*id)).collect()
    };
    if !taken.is_empty() {
        let text = plurals(format!("Deleted {} item(s)", taken.len()));
        offer(app, text, Deleted::Organizer(taken));
    }
}

/// Put back what a delete took out when its toast's Undo was pressed: same
/// ids, same places. Called every frame, whichever tab is shown.
pub(crate) fn poll(app: &mut App) {
    while let Some(deleted) = app.shell.toasts.take_action::<Deleted>(UNDO_DELETE) {
        let (what, restored, n) = match deleted {
            Deleted::Rows {
                history,
                crawl,
                links,
                forms,
            } => {
                let rows = history.len() + crawl.len();
                let known = links.len() + forms.len();
                app.shared.crawl.links.lock().extend(links);
                app.shared.crawl.forms.lock().extend(forms);
                let mut restored = app.shared.history.restore(history);
                if !crawl.is_empty() {
                    restored += app.shared.crawl.items.restore(crawl);
                }
                rows_changed(app);
                if rows == 0 {
                    ("found item", known, known)
                } else {
                    ("item", restored, rows)
                }
            }
            Deleted::Issues(issues) => {
                let n = issues.len();
                ("issue", restore_issues(app, issues), n)
            }
            Deleted::Organizer(items) => {
                let n = items.len();
                let organizer = app.shared.organizer();
                let mut organizer = organizer.lock();
                // The last one taken out first, so each lands where it was.
                let back = (items.into_iter().rev())
                    .filter(|(at, item)| organizer.put_back(*at, item.clone()))
                    .count();
                ("item", back, n)
            }
        };
        if restored == n {
            toast(
                Level::Success,
                plurals(format!("Restored {restored} {what}(s)")),
            );
        } else {
            // An id is taken again when something was recorded under it since.
            toast(
                Level::Warn,
                plurals(format!(
                    "Restored {restored} of {n} {what}(s): the other ids are in use again"
                )),
            );
        }
    }
}

fn restore_issues(app: &App, mut removed: Placed<ScanIssue>) -> usize {
    let mut issues = app.shared.issues.lock();
    let taken: HashSet<u64> = issues.iter().map(|issue| issue.id).collect();
    removed.retain(|(_, issue)| !taken.contains(&issue.id));
    let n = removed.len();
    // Lowest index first, so each one lands where it was.
    for (at, issue) in removed {
        let at = at.min(issues.len());
        issues.insert(at, issue);
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;
    use webprobe_core::net;

    fn issue(id: u64) -> ScanIssue {
        ScanIssue {
            id,
            name: format!("issue {id}"),
            ..Default::default()
        }
    }

    fn ids(app: &App) -> Vec<u64> {
        app.shared.issues.lock().iter().map(|i| i.id).collect()
    }

    fn undo(app: &mut App) -> bool {
        let pressed = app.shell.toasts.press_action(UNDO_DELETE);
        poll(app);
        pressed
    }

    #[test]
    fn deleted_issues_come_back_where_they_were() {
        let mut app = App::new(net::Shared::in_memory());
        *app.shared.issues.lock() = (1..=5).map(issue).collect();
        assert_eq!(delete_issues(&mut app, |i| [1, 3, 4].contains(&i.id)), 3);
        assert_eq!(ids(&app), [2, 5]);
        // One found meanwhile stays behind them.
        app.shared.issues.lock().push(issue(6));
        assert!(undo(&mut app));
        assert_eq!(ids(&app), [1, 2, 3, 4, 5, 6]);
        assert!(!undo(&mut app), "the Undo is spent");
        assert_eq!(delete_issues(&mut app, |_| false), 0);
        assert!(!undo(&mut app), "nothing went, so nothing is offered");
    }

    #[test]
    fn an_issue_whose_id_is_in_use_again_stays_away() {
        let mut app = App::new(net::Shared::in_memory());
        *app.shared.issues.lock() = vec![issue(1), issue(2)];
        delete_issues(&mut app, |_| true);
        let mut other = issue(2);
        other.name = "another".into();
        app.shared.issues.lock().push(other);
        assert!(undo(&mut app));
        assert_eq!(ids(&app), [1, 2]);
        assert_eq!(app.shared.issues.lock()[1].name, "another");
    }

    #[test]
    fn a_deleted_organizer_item_comes_back_in_its_collection() {
        let mut app = App::new(net::Shared::in_memory());
        let slot = app.shared.organizer();
        let (first, second, kept) = {
            let mut org = slot.lock();
            let coll = org.add_collection("kept");
            let first = org.add("a", "", "GET / HTTP/1.1\r\n\r\n", "", 1);
            let second = org.add("b", "", "GET / HTTP/1.1\r\n\r\n", "", 1);
            org.items[0].collection = coll;
            (first, second, coll)
        };
        app.org.sel = Some(first);
        delete_organizer_items(&mut app, &[first]);
        assert!(slot.lock().get(first).is_none());
        assert_eq!(app.org.sel, None);
        assert!(undo(&mut app));
        let org = slot.lock();
        assert_eq!(org.items[0].id, first);
        assert_eq!(org.items[0].collection, kept);
        assert_eq!(org.items[1].id, second);
        drop(org);
        // Several at once, whatever the order.
        let third = slot.lock().add("c", "", "GET / HTTP/1.1\r\n\r\n", "", 1);
        delete_organizer_items(&mut app, &[third, first]);
        assert_eq!(slot.lock().items.len(), 1);
        assert!(undo(&mut app));
        let ids: Vec<u64> = slot.lock().items.iter().map(|i| i.id).collect();
        assert_eq!(ids, [first, second, third]);
    }

    /// The rows and links of a site map branch come back together.
    #[test]
    fn a_deleted_branch_comes_back_with_its_links() {
        let mut app = App::new(net::Shared::in_memory());
        for id in 1..=2 {
            app.shared.history.push(net::HistEntry {
                id,
                host: "h.test".into(),
                path: format!("/{id}"),
                ..Default::default()
            });
        }
        let link = ("http://h.test".to_string(), "/linked".to_string());
        app.shared.crawl.links.lock().insert(link.clone());
        app.shared.crawl.forms.lock().add(FoundForm {
            origin: link.0.clone(),
            path: "/order".into(),
            fields: Vec::new(),
            request: "POST /order HTTP/1.1\r\n\r\n".into(),
        });
        assert_eq!(delete_branch(&mut app, |e| e.id == 1, |_, _| true), 1);
        assert_eq!(app.shared.history.len(), 1);
        assert!(app.shared.crawl.links.lock().is_empty());
        assert!(app.shared.crawl.forms.lock().is_empty());
        assert!(undo(&mut app));
        assert_eq!(app.shared.history.len(), 2);
        assert!(app.shared.crawl.links.lock().contains(&link));
        assert_eq!(app.shared.crawl.forms.lock().len(), 1);
    }

    /// What was deleted belongs to its project: once another one is open,
    /// there is nothing to put back.
    #[test]
    fn another_project_ends_the_undo() {
        let mut app = App::new(net::Shared::in_memory());
        *app.shared.issues.lock() = vec![issue(1)];
        delete_issues(&mut app, |_| true);
        // Settings alone leave it be.
        let settings = crate::project::ProjectData::default();
        crate::project_io::apply_project(&mut app, &settings, false);
        assert!(undo(&mut app));
        assert_eq!(ids(&app), [1]);
        delete_issues(&mut app, |_| true);
        let other = crate::project::ProjectData::new_project();
        crate::project_io::apply_project(&mut app, &other, true);
        assert!(!undo(&mut app));
        assert_eq!(ids(&app), [0u64; 0]);
    }
}
