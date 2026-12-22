//! The Contents table of Target > Site map: the items at the selected node,
//! in the table's order. An item that comes in is put at its place, so
//! traffic does not make a long table be sorted again.

use crate::background_view::Stop;
use crate::net::HistRow;
use crate::site_map::{SiteContents, node_holds};
use std::cmp::Ordering;

pub const SITE_KEY_CRAWL: u64 = 1 << 63;

/// #1335: one site map Contents row as a single `u64` for the table's
/// multi-row selection. Proxy history and crawler items number
/// independently, so the crawl flag takes the top bit.
pub fn site_key((is_crawl, id): (bool, u64)) -> u64 {
    if is_crawl { id | SITE_KEY_CRAWL } else { id }
}

/// What a site map Contents column sorts by: every column sorts (#952),
/// numbers and times by value.
pub fn site_sort_key(e: &crate::net::HistEntry, col: usize) -> String {
    match col {
        0 => crate::net::history_host(e),
        1 => e.method.clone(),
        2 => e.path.clone(),
        3 => e.params.to_string(),
        4 => e.status.clone(),
        5 => format!("{:020}", e.resp_len),
        6 => crate::history_filter::HistoryFilter::burp_mime_of(e).to_string(),
        7 => e.title.clone(),
        8 => e.note.clone().unwrap_or_default(),
        9 => format!("{:020}", e.ts),
        _ => String::new(),
    }
}

/// What the table shows: the node, every item without one, and the order.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Shown {
    pub origin: String,
    pub prefix: String,
    /// `usize::MAX`: the order of the site map's items.
    pub sort_col: usize,
    pub sort_asc: bool,
}

impl Shown {
    fn holds(&self, e: &HistRow) -> bool {
        self.origin.is_empty()
            || (node_holds(&e.path, &self.prefix) && crate::net::history_host_is(e, &self.origin))
    }

    fn sort_text(&self, row: &SiteRow) -> String {
        if self.sort_col == usize::MAX {
            return String::new();
        }
        site_sort_key(&row.entry, self.sort_col)
    }
}

#[derive(Clone)]
pub struct SiteRow {
    pub crawled: bool,
    pub entry: HistRow,
    /// Its place among the site map's items of its kind.
    place: usize,
}

#[derive(Default)]
pub struct SiteRows {
    pub rows: Vec<SiteRow>,
    /// Their selection keys ([`site_key`]).
    pub keys: Vec<u64>,
    shown: Shown,
    /// The contents the rows are from, and how many of their items were
    /// looked at.
    made: Option<u64>,
    seen: (usize, usize),
}

impl SiteRows {
    pub fn new(shown: Shown, contents: &SiteContents, stop: &Stop) -> Self {
        let mut rows = SiteRows {
            shown,
            made: Some(contents.made),
            ..Default::default()
        };
        rows.take_in(contents, stop);
        rows
    }

    /// How many items [`Self::take_in`] has yet to look at; `None` when the
    /// rows are for something else and have to be made anew.
    pub fn unread(&self, shown: &Shown, contents: &SiteContents) -> Option<usize> {
        let same = self.made == Some(contents.made) && self.shown == *shown;
        let (history, crawl) = contents.counts();
        same.then(|| history + crawl - self.seen.0 - self.seen.1)
    }

    /// Put the items added since the last call at their places.
    pub fn take_in(&mut self, contents: &SiteContents, stop: &Stop) {
        let shown = &self.shown;
        let mut new: Vec<(String, SiteRow)> = contents
            .after(self.seen)
            .filter(|(_, _, e)| !stop.is_set() && shown.holds(e))
            .map(|(crawled, place, entry)| {
                let row = SiteRow {
                    crawled,
                    entry: entry.clone(),
                    place,
                };
                (shown.sort_text(&row), row)
            })
            .collect();
        self.seen = contents.counts();
        let order = |a: (&str, &SiteRow), b: (&str, &SiteRow)| {
            let by_text = a.0.cmp(b.0);
            let by_text = if shown.sort_asc {
                by_text
            } else {
                by_text.reverse()
            };
            by_text.then_with(|| (a.1.crawled, a.1.place).cmp(&(b.1.crawled, b.1.place)))
        };
        new.sort_by(|a, b| order((&a.0, &a.1), (&b.0, &b.1)));
        if new.is_empty() {
            return;
        }
        // Where each new row goes among the old ones: a search, not a sort.
        let places: Vec<usize> = new
            .iter()
            .map(|(text, row)| {
                self.rows.partition_point(|old| {
                    order((&shown.sort_text(old), old), (text, row)) == Ordering::Less
                })
            })
            .collect();
        let mut old = std::mem::take(&mut self.rows).into_iter();
        let mut rows = Vec::with_capacity(old.len() + new.len());
        let mut taken = 0;
        for ((_, row), place) in new.into_iter().zip(places) {
            rows.extend(old.by_ref().take(place - taken));
            taken = place;
            rows.push(row);
        }
        rows.extend(old);
        self.keys = rows
            .iter()
            .map(|r| site_key((r.crawled, r.entry.id)))
            .collect();
        self.rows = rows;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::{HistEntry, Shared};
    use crate::site_map::SiteFilter;

    fn item(id: u64) -> HistEntry {
        HistEntry {
            id,
            host: ["a.test", "b.test"][usize::from(id.is_multiple_of(3))].into(),
            port: 80,
            method: ["GET", "POST"][usize::from(id.is_multiple_of(4))].into(),
            path: format!(
                "/{}/{}",
                ["x", "y"][usize::from(id.is_multiple_of(5))],
                id * 7 % 11
            ),
            resp_len: (id * 13 % 5) as usize,
            ..Default::default()
        }
    }

    /// Rows taken in as they come are the rows made at once, whatever the
    /// order, ties included.
    #[test]
    fn rows_taken_in_one_by_one_are_the_rows_made_at_once() {
        let nodes = [("", ""), ("http://a.test", "/"), ("http://a.test", "/x/")];
        for (origin, prefix) in nodes {
            for (sort_col, sort_asc) in [
                (usize::MAX, false),
                (0, true),
                (1, true),
                (1, false),
                (2, false),
                (5, true),
            ] {
                let shared = Shared::in_memory();
                let mut contents = SiteContents::in_place_of(0);
                let shown = Shown {
                    origin: origin.into(),
                    prefix: prefix.into(),
                    sort_col,
                    sort_asc,
                };
                let mut rows = SiteRows::new(shown.clone(), &contents, &Stop::default());
                for id in 1..=60 {
                    if id % 7 == 0 {
                        shared.crawl.items.push(item(id));
                    } else {
                        shared.history.push(item(id));
                    }
                    if id % 4 != 0 {
                        continue;
                    }
                    contents.follow(&shared, &SiteFilter::default(), &|_| true);
                    assert!(rows.unread(&shown, &contents).unwrap() > 0);
                    rows.take_in(&contents, &Stop::default());
                    assert_eq!(rows.unread(&shown, &contents), Some(0));
                    let anew = SiteRows::new(shown.clone(), &contents, &Stop::default());
                    assert_eq!(rows.keys, anew.keys, "{shown:?} at {id}");
                }
                assert_eq!(rows.rows.len(), rows.keys.len());
                assert_eq!(rows.keys.len() == 60, origin.is_empty());
                let old = contents.version;
                assert_eq!(rows.unread(&shown, &SiteContents::in_place_of(old)), None);
                assert_eq!(rows.unread(&Shown::default(), &contents), None);
            }
        }
    }
}
