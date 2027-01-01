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

/// The forms found, each once: pages that have the same form differ in the
/// values of its fields, such as a token, and the first page's are kept.
#[derive(Clone, Debug, Default)]
pub struct FoundForms(BTreeMap<(String, String, Vec<String>), FoundForm>);

impl FoundForms {
    /// Whether it is a new one.
    pub fn add(&mut self, form: FoundForm) -> bool {
        let key = (form.origin.clone(), form.path.clone(), form.fields.clone());
        if self.0.len() >= MAX || self.0.contains_key(&key) {
            return false;
        }
        self.0.insert(key, form);
        true
    }

    pub fn iter(&self) -> impl Iterator<Item = &FoundForm> {
        self.0.values()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Take out the forms that `which` selects by origin and path.
    pub fn take(&mut self, which: impl Fn(&str, &str) -> bool) -> Vec<FoundForm> {
        let gone = |(origin, path, _): &(String, String, Vec<String>)| which(origin, path);
        let (out, kept) = std::mem::take(&mut self.0)
            .into_iter()
            .partition(|(key, _)| gone(key));
        self.0 = kept;
        let out: BTreeMap<_, _> = out;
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
