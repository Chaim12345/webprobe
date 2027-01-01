//! The POST forms of pages, as site map items that nobody has requested.

use std::collections::BTreeMap;

/// How many of them are kept.
const MAX: usize = 10_000;

/// A POST form and the request that a user would send who changes nothing in
/// it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FoundForm {
    /// Where it goes: "scheme://host[:port]".
    pub origin: String,
    /// The path and query there.
    pub path: String,
    /// The names of its fields.
    pub fields: Vec<String>,
    pub request: String,
}

impl FoundForm {
    /// How its body is written, without a boundary.
    fn encoding(&self) -> &str {
        let head = self.request.split("\r\n\r\n").next().unwrap_or_default();
        let header = |line: &'_ str| line.to_ascii_lowercase().starts_with("content-type:");
        (head.lines().find(|line| header(line)))
            .and_then(|line| line.split([':', ';']).nth(1))
            .map_or("", str::trim)
    }
}

/// Origin, path, field names and encoding.
type Key = (String, String, Vec<String>, String);

/// The forms found, each once: pages that have the same form differ in the
/// values of its fields, such as a token, and the first page's are kept.
#[derive(Clone, Debug, Default)]
pub struct FoundForms {
    forms: BTreeMap<Key, FoundForm>,
    /// How often forms were taken out.
    taken: u64,
}

impl FoundForms {
    /// Whether it is a new one.
    pub fn add(&mut self, form: FoundForm) -> bool {
        let key = (
            form.origin.clone(),
            form.path.clone(),
            form.fields.clone(),
            form.encoding().to_string(),
        );
        if self.is_full() || self.forms.contains_key(&key) {
            return false;
        }
        self.forms.insert(key, form);
        true
    }

    /// Whether further forms are left out.
    pub fn is_full(&self) -> bool {
        self.forms.len() >= MAX
    }

    /// Differs when forms were added or taken out, also when there are as many
    /// as before: their number, and how often some were taken out.
    pub fn state(&self) -> (usize, u64) {
        (self.forms.len(), self.taken)
    }

    pub fn iter(&self) -> impl Iterator<Item = &FoundForm> {
        self.forms.values()
    }

    pub fn len(&self) -> usize {
        self.forms.len()
    }

    pub fn is_empty(&self) -> bool {
        self.forms.is_empty()
    }

    /// Take out the forms that `which` selects by origin and path.
    pub fn take(&mut self, which: impl Fn(&str, &str) -> bool) -> Vec<FoundForm> {
        let (out, kept): (BTreeMap<_, _>, _) = std::mem::take(&mut self.forms)
            .into_iter()
            .partition(|((origin, path, ..), _)| which(origin, path));
        self.forms = kept;
        self.taken += u64::from(!out.is_empty());
        out.into_values().collect()
    }
}

impl Extend<FoundForm> for FoundForms {
    fn extend<T: IntoIterator<Item = FoundForm>>(&mut self, forms: T) {
        for form in forms {
            self.add(form);
        }
    }
}

impl FromIterator<FoundForm> for FoundForms {
    fn from_iter<T: IntoIterator<Item = FoundForm>>(forms: T) -> Self {
        let mut all = Self::default();
        all.extend(forms);
        all
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form(path: &str, encoding: &str) -> FoundForm {
        FoundForm {
            origin: "http://a.test".into(),
            path: path.into(),
            fields: vec!["f".into()],
            request: format!("POST {path} HTTP/1.1\r\nContent-Type: {encoding}\r\n\r\nf="),
        }
    }

    #[test]
    fn forms_that_differ_in_their_encoding_are_two() {
        let mut all = FoundForms::default();
        assert!(all.add(form("/a", "application/x-www-form-urlencoded")));
        assert!(all.add(form("/a", "multipart/form-data; boundary=1")));
        assert!(!all.add(form("/a", "multipart/form-data; boundary=2")));
        assert_eq!(all.len(), 2);
    }

    #[test]
    fn a_form_in_place_of_another_shows_in_the_state() {
        let mut all = FoundForms::default();
        all.add(form("/a", "text/plain"));
        let before = all.state();
        assert_eq!(all.take(|_, path| path == "/a").len(), 1);
        all.add(form("/b", "text/plain"));
        assert_eq!(all.len(), 1);
        assert_ne!(all.state(), before);
    }

    #[test]
    fn a_full_list_says_so() {
        let mut all: FoundForms = (0..MAX - 1).map(|n| form(&format!("/{n}"), "")).collect();
        assert!(!all.is_full());
        assert!(all.add(form("/last", "")) && all.is_full());
        assert!(!all.add(form("/more", "")));
    }
}
