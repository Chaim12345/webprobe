//! What changed between a saved collection and a new import of its
//! definition: requests added, removed and changed.

use super::raw::url_parts;
use super::{Collection, SavedRequest, Selected, all_requests};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    Added,
    Removed,
    Changed,
}

impl Change {
    pub fn label(self) -> &'static str {
        match self {
            Change::Added => "Added",
            Change::Removed => "Removed",
            Change::Changed => "Changed",
        }
    }
}

/// One request that differs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffEntry {
    pub change: Change,
    pub method: String,
    pub path: String,
    /// "Folder / request".
    pub name: String,
    /// For a changed request: what about it, by field. No values, which may
    /// be secrets.
    pub fields: Vec<&'static str>,
}

/// The path of a saved URL, whatever stands for its origin.
fn path_of(url: &str) -> &str {
    let (_, _, rest) = url_parts(url);
    let path = rest.split(['?', '#']).next().unwrap_or("");
    if path.is_empty() { "/" } else { path }
}

fn folder_of(s: &Selected<'_>) -> Vec<String> {
    s.folders.iter().map(|f| f.name.clone()).collect()
}

fn differences(old: &Selected<'_>, new: &Selected<'_>) -> Vec<&'static str> {
    let (a, b): (&SavedRequest, &SavedRequest) = (old.request, new.request);
    [
        ("name", a.name != b.name),
        ("folder", folder_of(old) != folder_of(new)),
        ("URL", a.url != b.url),
        ("query parameters", a.params != b.params),
        ("path variables", a.path_variables != b.path_variables),
        ("headers", a.headers != b.headers),
        ("body", a.body != b.body),
        ("auth", a.auth != b.auth),
        ("description", a.description != b.description),
    ]
    .into_iter()
    .filter_map(|(field, differs)| differs.then_some(field))
    .collect()
}

fn entry(change: Change, s: &Selected<'_>, fields: Vec<&'static str>) -> DiffEntry {
    DiffEntry {
        change,
        method: s.request.method.clone(),
        path: path_of(&s.request.url).to_string(),
        name: s.name.clone(),
        fields,
    }
}

/// The requests of `new` against those of `old`, matched by method and
/// path, and by name where several share them. Added and changed ones come
/// in the new document's order, then the removed ones.
pub fn diff_collections(old: &Collection, new: &Collection) -> Vec<DiffEntry> {
    let before = all_requests(old);
    let after = all_requests(new);
    let same = |a: &Selected<'_>, b: &Selected<'_>| {
        a.request.method.eq_ignore_ascii_case(&b.request.method)
            && path_of(&a.request.url) == path_of(&b.request.url)
    };
    let mut matched: Vec<Option<usize>> = vec![None; after.len()];
    let mut taken = vec![false; before.len()];
    // Same name first, so that two requests to one path keep their own.
    for by_name in [true, false] {
        for (i, b) in after.iter().enumerate() {
            if matched[i].is_some() {
                continue;
            }
            let found = before.iter().enumerate().position(|(j, a)| {
                !taken[j] && same(a, b) && (!by_name || a.request.name == b.request.name)
            });
            if let Some(j) = found {
                matched[i] = Some(j);
                taken[j] = true;
            }
        }
    }
    let mut out = Vec::new();
    for (b, found) in after.iter().zip(&matched) {
        match found {
            None => out.push(entry(Change::Added, b, Vec::new())),
            Some(j) => {
                let fields = differences(&before[*j], b);
                if !fields.is_empty() {
                    out.push(entry(Change::Changed, b, fields));
                }
            }
        }
    }
    for (a, used) in before.iter().zip(&taken) {
        if !used {
            out.push(entry(Change::Removed, a, Vec::new()));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api_client::import_openapi;

    fn api(paths: serde_json::Value) -> Collection {
        let doc = serde_json::json!({
            "openapi": "3.0.0",
            "info": {"title": "t", "version": "1"},
            "servers": [{"url": "https://api.test"}],
            "paths": paths,
        });
        import_openapi(&doc.to_string()).unwrap()
    }

    #[test]
    fn a_new_definition_names_what_was_added_removed_and_changed() {
        let old = api(serde_json::json!({
            "/users": {"get": {"summary": "list"}},
            "/old": {"delete": {"summary": "gone"}},
            "/same": {"get": {"summary": "same"}},
        }));
        let new = api(serde_json::json!({
            "/users": {"get": {"summary": "list", "parameters": [
                {"name": "page", "in": "query", "schema": {"type": "integer"}}]}},
            "/same": {"get": {"summary": "same"}},
            "/new": {"post": {"summary": "made"}},
        }));
        let found = diff_collections(&old, &new);
        let of = |change: Change| -> Vec<(&str, &str)> {
            found
                .iter()
                .filter(|e| e.change == change)
                .map(|e| (e.method.as_str(), e.path.as_str()))
                .collect()
        };
        assert_eq!(of(Change::Added), [("POST", "/new")]);
        assert_eq!(of(Change::Removed), [("DELETE", "/old")]);
        assert_eq!(of(Change::Changed), [("GET", "/users")]);
        let changed = found.iter().find(|e| e.change == Change::Changed).unwrap();
        assert_eq!(changed.fields, ["query parameters"]);
        assert!(diff_collections(&new, &new).is_empty());
    }
}
