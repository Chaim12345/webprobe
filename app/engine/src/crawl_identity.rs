//! Whether a rendered page is one already known: it is described by matchers
//! for what can be done on it, and a matcher that fails on a new page is
//! loosened and kept that way, so a page learns which of its parts vary.

use std::collections::BTreeMap;

use serde::Deserialize;

use crate::crawl_lookalike::record_key;

/// What the page offers: links, frames, forms and controls, as
/// `[kind, address, text, id]`.
pub(crate) const ACTIONS_JS: &str = r#"(() => {
  const out = [];
  const add = (kind, address, text, id) =>
    out.push({kind, address: address || '', text: (text || '').trim().slice(0, 80), id: id || ''});
  document.querySelectorAll('a[href], area[href]').forEach(e => add('link', e.href, e.innerText, e.id));
  document.querySelectorAll('frame[src], iframe[src]').forEach(e => add('frame', e.src, e.title, e.id));
  document.querySelectorAll('form').forEach(f => add('form', f.action || location.href,
    (f.getAttribute('method') || 'get') + ' ' + Array.from(f.elements, e => e.name).filter(Boolean).join(','), f.id));
  document.querySelectorAll('button, [role=button], [role=menuitem], [role=tab], [onclick]').forEach(e => {
    if (!e.closest('form')) add('click', '', e.getAttribute('aria-label') || e.innerText, e.id);
  });
  return JSON.stringify(out);
})()"#;

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
pub(crate) struct Action {
    pub kind: String,
    #[serde(default)]
    pub address: String,
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub id: String,
}

/// How much of an action must be the same, strongest first.
const EXACT: u8 = 5;
const ADDRESS: u8 = 4;
const NAMES: u8 = 3;
const SHAPE: u8 = 2;
const TEXT: u8 = 1;

/// How many actions may be unaccounted for between a page and what is known
/// of it.
const TOLERATED: usize = 2;

/// The address with the values of its query blanked.
fn without_values(address: &str) -> String {
    let Some((path, query)) = address.split_once('?') else {
        return address.to_string();
    };
    let names: Vec<&str> = query
        .split('&')
        .map(|p| p.split_once('=').map_or(p, |p| p.0))
        .collect();
    format!("{path}?{}", names.join("&"))
}

fn shape(address: &str) -> String {
    record_key(address).unwrap_or_else(|| address.to_string())
}

/// Whether `new` is the action `known` when compared at `level`.
fn alike(known: &Action, new: &Action, level: u8) -> bool {
    if known.kind != new.kind {
        return false;
    }
    let address = !known.address.is_empty();
    match level {
        EXACT => known == new,
        ADDRESS if address => known.address == new.address,
        ADDRESS => !known.id.is_empty() && known.id == new.id,
        NAMES => address && without_values(&known.address) == without_values(&new.address),
        SHAPE => address && shape(&known.address) == shape(&new.address),
        TEXT => !known.text.is_empty() && known.text == new.text,
        _ => false,
    }
}

#[derive(Debug)]
struct Page {
    /// Each known action with the level it is compared at.
    actions: Vec<(Action, u8)>,
    /// The structure of a page that offers nothing to do.
    outline: String,
}

/// How well a new page fits a known one: the levels the matchers would have
/// afterwards, and what it costs.
struct Fit {
    levels: Vec<u8>,
    cost: usize,
}

fn fit(page: &Page, new: &[Action]) -> Option<Fit> {
    let mut used = vec![false; new.len()];
    let mut levels: Vec<u8> = page.actions.iter().map(|a| a.1).collect();
    let (mut matched, mut unmatched, mut cost) = (0, 0, 0);
    // Strongest matchers choose first, so that a loose one takes what is left.
    let mut order: Vec<usize> = (0..page.actions.len()).collect();
    order.sort_by_key(|i| std::cmp::Reverse(page.actions[*i].1));
    for i in order {
        let (known, level) = &page.actions[i];
        let found = (1..=*level).rev().find_map(|level| {
            let node = (0..new.len()).find(|n| !used[*n] && alike(known, &new[*n], level))?;
            Some((node, level))
        });
        match found {
            Some((node, level)) => {
                used[node] = true;
                levels[i] = level;
                matched += 1;
                cost += usize::from(EXACT - level);
            }
            None => {
                unmatched += 1;
                cost += 6;
            }
        }
    }
    unmatched += used.iter().filter(|u| !**u).count();
    // Most of what a page offers must be recognised.
    (matched > 0 && unmatched <= TOLERATED && unmatched <= matched).then_some(Fit {
        levels,
        cost: cost + unmatched,
    })
}

/// The pages seen so far.
#[derive(Default)]
pub(crate) struct Pages {
    pages: Vec<Page>,
    /// Pages by the shape of each of their actions, to find candidates.
    index: BTreeMap<String, Vec<usize>>,
}

fn features(actions: &[Action]) -> impl Iterator<Item = String> + '_ {
    actions.iter().map(|a| {
        let what = if a.address.is_empty() {
            a.text.clone()
        } else {
            without_values(&shape(&a.address))
        };
        format!("{} {what}", a.kind)
    })
}

impl Pages {
    /// The number of the known page that `actions` and `outline` are, adding
    /// it when it is new.
    pub(crate) fn place(&mut self, actions: &[Action], outline: &str) -> usize {
        if actions.is_empty() {
            let same = self
                .pages
                .iter()
                .position(|p| p.actions.is_empty() && p.outline == outline);
            return same.unwrap_or_else(|| self.add(actions, outline));
        }
        let mut candidates: Vec<usize> = features(actions)
            .filter_map(|f| self.index.get(&f))
            .flatten()
            .copied()
            .collect();
        candidates.sort_unstable();
        candidates.dedup();
        let best = candidates
            .into_iter()
            .filter_map(|id| fit(&self.pages[id], actions).map(|f| (id, f)))
            .min_by_key(|(_, f)| f.cost);
        let Some((id, fit)) = best else {
            return self.add(actions, outline);
        };
        for (action, level) in self.pages[id].actions.iter_mut().zip(fit.levels) {
            action.1 = level;
        }
        id
    }

    fn add(&mut self, actions: &[Action], outline: &str) -> usize {
        let id = self.pages.len();
        for feature in features(actions) {
            let ids = self.index.entry(feature).or_default();
            if ids.last() != Some(&id) {
                ids.push(id);
            }
        }
        self.pages.push(Page {
            actions: actions.iter().map(|a| (a.clone(), EXACT)).collect(),
            outline: outline.to_string(),
        });
        id
    }
}

#[cfg(test)]
mod tests {
    use super::{Action, Pages};

    fn link(address: &str, text: &str) -> Action {
        Action {
            kind: "link".into(),
            address: address.into(),
            text: text.into(),
            id: String::new(),
        }
    }

    fn item(n: u32) -> Vec<Action> {
        vec![
            link("http://h/", "home"),
            link("http://h/about", "about"),
            link(&format!("http://h/item/{n}/reviews"), "reviews"),
        ]
    }

    #[test]
    fn views_of_different_records_are_one_page() {
        let mut pages = Pages::default();
        let first = pages.place(&item(1), "a");
        assert_eq!(pages.place(&item(2), "b"), first);
        assert_eq!(pages.place(&item(3), "c"), first);
    }

    #[test]
    fn pages_that_offer_different_things_stay_apart() {
        let mut pages = Pages::default();
        let a = pages.place(&[link("http://h/a", "a")], "o");
        let b = pages.place(&[link("http://h/b", "b")], "o");
        assert_ne!(a, b);
        // A shared menu does not make two pages one.
        let menu = |more: &[&str]| {
            let mut page = vec![link("http://h/", "home")];
            page.extend(more.iter().map(|p| link(&format!("http://h/{p}"), p)));
            page
        };
        let cart = pages.place(&menu(&["cart", "pay", "coupon"]), "o");
        let account = pages.place(&menu(&["password", "email", "delete"]), "o");
        assert_ne!(cart, account);
    }

    #[test]
    fn a_page_with_nothing_to_do_is_known_by_its_structure() {
        let mut pages = Pages::default();
        let a = pages.place(&[], "h1,p");
        assert_eq!(pages.place(&[], "h1,p"), a);
        assert_ne!(pages.place(&[], "table"), a);
    }
}
