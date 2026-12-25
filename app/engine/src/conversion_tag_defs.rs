//! What a conversion tag of the user's own is made of. The type stands by
//! itself so that the tool settings, which save the tags, and
//! `conversion_tags`, which reads the settings, do not need each other.

use serde::{Deserialize, Serialize};

/// A tag the user defined from other tags. It is data: a name, the names of
/// its arguments, and tag text in which `$input` stands for the text between
/// the tags and `$name` for an argument. Nothing in it is a program, so a
/// project or options file from someone else can hold tags without holding
/// code.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomTag {
    #[serde(default)]
    pub name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub params: Vec<String>,
    #[serde(default)]
    pub body: String,
    /// What it is for, for the list.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}
