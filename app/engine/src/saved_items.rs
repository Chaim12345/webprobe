//! Settings saved under a name, for every project of this user: actions of
//! session rules (#2111) and recipes of the Decoder (#2095).
//!
//! One small JSON file for each item, in WebProbe's data directory and
//! readable by its owner alone. The files are outside any project, so a key, a
//! password or a token is left out, and the item says what is missing. Only the
//! value of a "set header", "set cookie" or "set parameter" action can be kept,
//! when the user asks for it.

use std::io::Read as _;
use std::path::PathBuf;

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use webprobe_codec::{arg_ops, steps::Step};
use webprobe_support::files::file_name_for;

use crate::net::{NameFilter, SessionCheck, SessionRule};

/// The largest file read. An item is a few kilobytes.
const MAX_FILE: u64 = 1 << 20;
/// The most steps a recipe has.
const MAX_STEPS: usize = 100;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    SessionAction,
    Recipe,
}

impl Kind {
    fn folder(self) -> &'static str {
        match self {
            Kind::SessionAction => "session-actions",
            Kind::Recipe => "recipes",
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SavedError {
    #[error("Give it a name first")]
    NoName,
    #[error("This name would use the file of \"{0}\"; choose another one")]
    Taken(String),
    #[error("There is no saved item \"{0}\"")]
    Missing(String),
    #[error("The file of \"{0}\" cannot be read by this version")]
    Unreadable(String),
    #[error("A recipe has at most 100 operations")]
    TooLong,
    #[error("The library could not be read or written: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Serialize, Deserialize)]
struct Named<T> {
    name: String,
    item: T,
}

/// The folder with the saved items.
#[derive(Clone, Debug)]
pub struct Library {
    root: PathBuf,
}

impl Library {
    /// This user's library.
    pub fn user() -> Library {
        let data = webprobe_support::paths::Lookup::process().data_dir();
        Library::at(data.join("saved"))
    }

    pub fn at(root: PathBuf) -> Library {
        Library { root }
    }

    fn path(&self, kind: Kind, name: &str) -> PathBuf {
        self.root.join(kind.folder()).join(file_name_for(name))
    }

    /// The names of the items, in alphabetical order. A file that is not an
    /// item is passed over.
    pub fn names(&self, kind: Kind) -> Result<Vec<String>, SavedError> {
        let files = match std::fs::read_dir(self.root.join(kind.folder())) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            files => files?,
        };
        let mut names = Vec::new();
        for file in files {
            let path = file?.path();
            if path.extension().is_some_and(|e| e == "json")
                && let Ok(Some(found)) = read::<serde::de::IgnoredAny>(&path)
            {
                names.push(found.name);
            }
        }
        names.sort_by_key(|n| n.to_lowercase());
        Ok(names)
    }

    pub fn load<T: DeserializeOwned>(&self, kind: Kind, name: &str) -> Result<T, SavedError> {
        match read::<T>(&self.path(kind, name)) {
            Ok(Some(found)) if found.name == name => Ok(found.item),
            Ok(_) => Err(SavedError::Missing(name.into())),
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                Err(SavedError::Unreadable(name.into()))
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Save `item`, replacing the one of the same name.
    pub fn save<T: Serialize>(&self, kind: Kind, name: &str, item: T) -> Result<(), SavedError> {
        let name = name.trim();
        if name.is_empty() {
            return Err(SavedError::NoName);
        }
        let path = self.path(kind, name);
        // Two names can give one file: "a/b" and "a:b", and on Windows and
        // macOS "Log in" and "log in".
        if let Ok(Some(there)) = read::<serde::de::IgnoredAny>(&path)
            && there.name != name
        {
            return Err(SavedError::Taken(there.name));
        }
        std::fs::create_dir_all(self.root.join(kind.folder()))?;
        let name = name.to_string();
        let text =
            serde_json::to_vec_pretty(&Named { name, item }).map_err(std::io::Error::from)?;
        Ok(webprobe_support::files::write_private_atomic(&path, &text)?)
    }

    /// Delete an item. One that is gone already is no error.
    pub fn remove(&self, kind: Kind, name: &str) -> Result<(), SavedError> {
        match webprobe_support::files::remove(&self.path(kind, name)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }
}

/// The item in a file; None when there is no file.
fn read<T: DeserializeOwned>(path: &std::path::Path) -> std::io::Result<Option<Named<T>>> {
    let file = match std::fs::File::open(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        file => file?,
    };
    let mut bytes = Vec::new();
    file.take(MAX_FILE + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_FILE {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    // Without the parser's message, which can quote a value.
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|_| std::io::ErrorKind::InvalidData.into())
}

/// The action of a session rule, without the rule's name, tools and scope.
///
/// The fields are those of [`SessionRule`].
#[derive(Serialize, Deserialize)]
pub struct SavedAction {
    action: String,
    #[serde(default)]
    value: String,
    #[serde(default)]
    check: String,
    check_invalid_on_match: bool,
    #[serde(default)]
    check_how: SessionCheck,
    tolerate_url_mismatch: bool,
    #[serde(default)]
    cookies: NameFilter,
    #[serde(default)]
    params: NameFilter,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sign: Option<crate::signing::Signing>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    auth: Option<crate::authn::Authentication>,
    /// What was not saved, in words.
    #[serde(default)]
    pub left_out: Vec<String>,
}

/// What stands between the name and the value of an action that sets one.
fn separator(action: &str) -> Option<char> {
    match action {
        "set header" | crate::net::UPDATE_HEADER => Some(':'),
        "set cookie" | "set parameter" => Some('='),
        other => crate::net::set_value_action(other).map(|_| '='),
    }
}

/// Whether the rule's action holds a fixed value, which may be a secret. One
/// that a macro fills in ("Bearer {token}") is not fixed.
pub fn has_fixed_value(rule: &SessionRule) -> bool {
    // The replacement of "match and replace" is all fixed.
    if rule.action == crate::net::MATCH_REPLACE {
        return !rule.value.is_empty();
    }
    let value = separator(&rule.action).and_then(|s| rule.value.split_once(s));
    value.is_some_and(|(_, v)| {
        let filled = v
            .split_once('{')
            .is_some_and(|(_, rest)| rest.contains('}'));
        !v.trim().is_empty() && !filled
    })
}

impl SavedAction {
    /// `keep_value`: save a fixed value too ([`has_fixed_value`]).
    pub fn of(rule: &SessionRule, keep_value: bool) -> SavedAction {
        let mut saved = SavedAction {
            action: rule.action.clone(),
            value: rule.value.clone(),
            check: rule.check.clone(),
            check_invalid_on_match: rule.check_invalid_on_match,
            check_how: rule.check_how.clone(),
            tolerate_url_mismatch: rule.tolerate_url_mismatch,
            cookies: rule.cookies.clone(),
            params: rule.params.clone(),
            sign: None,
            auth: None,
            left_out: Vec::new(),
        };
        if !keep_value && has_fixed_value(rule) {
            let name = separator(&rule.action).and_then(|s| rule.value.find(s));
            saved.value.truncate(name.map_or(0, |at| at + 1));
            saved.left_out.push("the value".into());
        }
        // The settings of an action the rule had before stay behind.
        if rule.action == crate::net::SIGN_ACTION
            && let Some(mut signing) = rule.sign.clone()
        {
            if !signing.secrets().is_empty() {
                saved
                    .left_out
                    .push("the secrets of the signing scheme".into());
            }
            signing.hide_secrets("");
            saved.sign = Some(signing);
        }
        if rule.action == crate::net::AUTH_ACTION
            && let Some(mut auth) = rule.auth.clone()
        {
            if auth.method.has_secrets() {
                saved
                    .left_out
                    .push("the secrets of the authentication".into());
            }
            auth.method.hide_secrets("");
            auth.label.clear();
            saved.auth = Some(auth);
        }
        saved
    }

    /// Give `rule` this action. Its name, tools and scope stay.
    pub fn put_into(&self, rule: &mut SessionRule) {
        rule.action.clone_from(&self.action);
        rule.value.clone_from(&self.value);
        rule.check.clone_from(&self.check);
        rule.check_invalid_on_match = self.check_invalid_on_match;
        rule.check_how = self.check_how.clone();
        rule.tolerate_url_mismatch = self.tolerate_url_mismatch;
        rule.cookies = self.cookies.clone();
        rule.params = self.params.clone();
        rule.sign.clone_from(&self.sign);
        rule.auth.clone_from(&self.auth);
    }

    /// The macros it names, which are a project's own.
    pub fn macros(&self) -> Vec<&str> {
        let runs = matches!(
            self.action.as_str(),
            "run macro" | "post-request macro" | "check session"
        );
        let own =
            (runs && self.value != crate::net::BROWSER_RECOVERY).then_some(self.value.as_str());
        let check = (self.action == "check session").then_some(self.check_how.by_macro.as_str());
        own.into_iter()
            .chain(check)
            .filter(|m| !m.is_empty())
            .collect()
    }

    /// What the user has to see to before the action works, one line each.
    /// `macros`: the names of the project's.
    pub fn to_do(&self, macros: &[String]) -> Vec<String> {
        let mut out: Vec<String> = (self.left_out.iter())
            .map(|what| format!("{what} is not in the library: fill it in"))
            .collect();
        for name in self.macros() {
            if !macros.iter().any(|m| m == name) {
                out.push(format!("this project has no macro \"{name}\""));
            }
        }
        out
    }
}

/// One operation of a saved recipe.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecipeStep {
    pub op: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    /// A key was left out: ask for it before the step runs.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ask: bool,
}

/// A chain of Decoder operations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Recipe {
    pub steps: Vec<RecipeStep>,
}

impl Recipe {
    pub fn of<'a>(steps: impl IntoIterator<Item = &'a Step>) -> Result<Recipe, SavedError> {
        let steps: Vec<RecipeStep> = steps.into_iter().map(without_keys).collect();
        if steps.len() > MAX_STEPS {
            return Err(SavedError::TooLong);
        }
        Ok(Recipe { steps })
    }
}

/// The step as a recipe keeps it. A key that is written out is left out and
/// asked for; the name of a stored key (`key:name`) stays, since it is no
/// secret.
fn without_keys(step: &Step) -> RecipeStep {
    let mut args = step.args.clone();
    let mut ask = false;
    let op = arg_ops::find(&step.op).map(|i| &arg_ops::BUILT_IN[i]);
    if let Some(op) = op
        && let Some(i) = op.key_param()
        && step.key_name().is_none()
    {
        let given = args.get(i).is_some_and(|a| !a.is_empty());
        ask = given || i < op.min;
        if let Some(arg) = args.get_mut(i) {
            arg.clear();
        }
    }
    RecipeStep {
        op: step.op.clone(),
        args,
        ask,
    }
}

#[cfg(test)]
#[path = "saved_items_tests.rs"]
mod tests;
