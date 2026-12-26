//! Pages that are one view of a different record each: once two addresses
//! that differ only in an identifier have rendered with the same structure,
//! the others are not loaded. And among pages equally deep, the browser
//! crawl takes next the one from the list it has entered least.

use std::collections::{BTreeMap, BTreeSet};

/// The structure of the rendered page, without its text: each kind of
/// element (tag, name, class, form method) once.
pub(crate) const OUTLINE_JS: &str = r#"(() => {
  const kinds = new Set(Array.from(document.querySelectorAll('body *'), e =>
    [e.tagName, e.getAttribute('name'), e.getAttribute('class'), e.getAttribute('method')].join('|')));
  return JSON.stringify(Array.from(kinds).sort());
})()"#;

/// Whether this part of an address names one record: a number, a UUID, or a
/// long run of hex digits.
fn is_identifier(s: &str) -> bool {
    let digits = s.bytes().any(|b| b.is_ascii_digit());
    let number = !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let hex = s.len() >= 8 && s.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-');
    number || (digits && hex)
}

/// `url` with its identifiers blanked, in the path, the query values and a
/// fragment route. `None` when it has none.
pub(crate) fn record_key(url: &str) -> Option<String> {
    let mut key = String::with_capacity(url.len());
    let mut found = false;
    let after_host = url.find("://").map_or(0, |i| i + 3);
    let path = url[after_host..]
        .find(['/', '?', '#'])
        .map_or(url.len(), |i| after_host + i);
    key.push_str(&url[..path]);
    for part in url[path..].split_inclusive(['/', '?', '&', '=', '#']) {
        let value = part.trim_end_matches(['/', '?', '&', '=', '#']);
        if is_identifier(value) {
            found = true;
            key.push_str("{}");
            key.push_str(&part[value.len()..]);
        } else {
            key.push_str(part);
        }
    }
    found.then_some(key)
}

/// The list an address is one entry of: its path without the last part, and
/// the names in its query.
pub(crate) fn list_of(url: &str) -> String {
    let url = url.split('#').next().unwrap_or(url);
    let (path, query) = url.split_once('?').unwrap_or((url, ""));
    let parent = path
        .trim_end_matches('/')
        .rsplit_once('/')
        .map_or("", |p| p.0);
    let mut names: Vec<&str> = query
        .split('&')
        .map(|p| p.split_once('=').map_or(p, |p| p.0))
        .collect();
    names.sort_unstable();
    format!("{parent}?{}", names.join("&"))
}

/// What the crawl has learned about views that repeat.
#[derive(Default)]
pub(crate) struct LookAlikes {
    arrived: BTreeMap<(String, String), BTreeSet<String>>,
    folded: BTreeSet<String>,
}

impl LookAlikes {
    /// The crawl loaded `url` and it rendered with `outline`.
    pub(crate) fn arrived(&mut self, url: &str, outline: &str) {
        if let Some(key) = record_key(url) {
            let seen = self
                .arrived
                .entry((key.clone(), outline.to_string()))
                .or_default();
            seen.insert(url.to_string());
            if seen.len() >= 2 {
                self.folded.insert(key);
            }
        }
    }

    /// Whether `url` would show a view already seen often enough.
    pub(crate) fn folds(&self, url: &str) -> bool {
        record_key(url).is_some_and(|key| self.folded.contains(&key))
    }
}

#[cfg(test)]
mod tests {
    use super::{LookAlikes, list_of, record_key};

    #[test]
    fn only_identifiers_are_blanked() {
        let key = |u| record_key(u);
        assert_eq!(
            key("http://127.0.0.1:8/item/7"),
            key("http://127.0.0.1:8/item/31")
        );
        assert_eq!(
            key("http://h/p?id=4&x=a").as_deref(),
            Some("http://h/p?id={}&x=a")
        );
        assert_eq!(
            key("http://h/#/order/5f3a9c0e-11").as_deref(),
            Some("http://h/#/order/{}")
        );
        assert_eq!(key("http://h/about"), None);
        assert_eq!(key("http://10.0.0.1/api/v2/users"), None);
        assert_eq!(key("http://h/added"), None);
    }

    #[test]
    fn a_view_is_folded_after_two_records_show_it() {
        let mut alike = LookAlikes::default();
        alike.arrived("http://h/item/1", "A");
        alike.arrived("http://h/item/1", "A");
        assert!(!alike.folds("http://h/item/2"), "one record");
        alike.arrived("http://h/item/2", "B");
        assert!(!alike.folds("http://h/item/3"), "two different views");
        alike.arrived("http://h/item/3", "A");
        assert!(alike.folds("http://h/item/4"));
        assert!(!alike.folds("http://h/user/4"));
    }

    #[test]
    fn a_list_is_the_parent_path_and_the_query_names() {
        assert_eq!(
            list_of("http://h/news/alpha"),
            list_of("http://h/news/beta/")
        );
        assert_ne!(
            list_of("http://h/news/alpha"),
            list_of("http://h/help/start")
        );
        assert_eq!(list_of("http://h/p?b=1&a=2"), list_of("http://h/q?a=9&b=8"));
    }
}
