//! ASP.NET ViewState: read `__VIEWSTATE` and `__EVENTVALIDATION` values as a
//! tree, change values in it, write it back and compute its MAC.
//!
//! Two formats are read. The binary one (first bytes FF 01) is what
//! `ObjectStateFormatter` writes, and so what `LosFormatter` writes since
//! ASP.NET 2.0; the token numbers and what follows each are those of the
//! .NET Framework reference source (`System.Web.UI.ObjectStateFormatter`).
//! The text one (`t<...;...>`) is ASP.NET 1.x's `LosFormatter`, in
//! [`text`]; its grammar is the one the passive check's reader accepts.
//!
//! The data comes from the other side and is not trusted: nesting stops at
//! [`MAX_DEPTH`], a value larger than [`MAX_BYTES`] or with more than
//! [`MAX_NODES`] values is refused, and a count is checked against the bytes
//! that are left before anything is allocated for it.
//!
//! The passive check "ASP.NET ViewState without MAC enabled" has its own
//! reader ([`mac`]), which answers one question the way
//! Burp does. [`Reading::scanner_reports`] asks that reader, so this tool
//! and the issue say the same thing about a value.

pub mod command;
pub mod mac;
mod message;
mod text;

#[cfg(test)]
mod tests;

pub use message::{Coding, Field, Found, find, replace};

use std::borrow::Cow;

use webprobe_support::util;

/// Deepest nesting read.
pub const MAX_DEPTH: usize = 256;
/// Largest decoded value read.
pub const MAX_BYTES: usize = 16 << 20;
/// Most values in one tree.
pub const MAX_NODES: usize = 500_000;

/// Why a value could not be read or changed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ViewStateError {
    #[error("the value is not Base64")]
    NotBase64,
    #[error("the value is empty")]
    Empty,
    #[error("the value is larger than {} MiB", MAX_BYTES >> 20)]
    TooLarge,
    #[error("the data ends at byte {0}, where more is expected")]
    Truncated(usize),
    #[error("byte {at}: {token} is not a ViewState token")]
    UnknownToken { at: usize, token: u8 },
    #[error("byte {0}: values are nested more than {MAX_DEPTH} deep")]
    TooDeep(usize),
    #[error("the value holds more than {MAX_NODES} values")]
    TooManyNodes,
    #[error("byte {0}: a number is not valid here")]
    BadNumber(usize),
    #[error("byte {0}: a reference to a type that was not named before")]
    BadTypeRef(usize),
    #[error("byte {0}: {1}")]
    Syntax(usize, &'static str),
    #[error("{0}")]
    Edit(String),
}

fn edit_error(text: impl Into<String>) -> ViewStateError {
    ViewStateError::Edit(text.into())
}

/// A string of the data. .NET writes UTF-8; bytes that are not are kept as
/// they came, so an unchanged tree writes back the same bytes.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Text(pub Vec<u8>);

impl Text {
    pub fn shown(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(&self.0)
    }
}

impl From<&str> for Text {
    fn from(s: &str) -> Self {
        Text(s.as_bytes().to_vec())
    }
}

impl std::fmt::Debug for Text {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self.shown())
    }
}

/// A type the data names: by its place in the list of types named so far,
/// or by name, which adds it to that list.
#[derive(Clone, Debug, PartialEq)]
pub enum TypeRef {
    /// Its number, and the name behind it when the list has one.
    Index(i32, Option<String>),
    /// A full type name.
    Name(Text),
    /// A type name within System.Web (binary format only).
    LocalName(Text),
}

impl TypeRef {
    pub fn shown(&self) -> String {
        match self {
            TypeRef::Index(_, Some(name)) => name.clone(),
            TypeRef::Index(i, None) => format!("type {i}"),
            TypeRef::Name(t) | TypeRef::LocalName(t) => t.shown().into_owned(),
        }
    }
}

/// The types `ObjectStateFormatter` starts its list with.
const KNOWN_TYPES: [&str; 4] = [
    "System.Object",
    "System.Int32",
    "System.String",
    "System.Boolean",
];

/// One value. Each variant is one token of the binary format; the text
/// format uses those it has a spelling for. A value that holds others
/// (a pair, a list) carries only how many: the values themselves follow it
/// in the [`Tree`].
#[derive(Clone, Debug, PartialEq)]
pub enum Node {
    Null,
    EmptyString,
    /// The integer 0, which has a token of its own.
    Zero,
    True,
    False,
    EmptyColor,
    EmptyUnit,
    Int16(i16),
    Int32(i32),
    Byte(u8),
    Char(char),
    String(Text),
    /// `DateTime.ToBinary()`: ticks and kind.
    DateTime(i64),
    Double(f64),
    Single(f32),
    /// ARGB.
    Color(i32),
    /// A member of `System.Drawing.KnownColor`.
    KnownColor(i32),
    Enum(TypeRef, i32),
    Pair,
    Triplet,
    /// An array of a type, and how many values it holds.
    Array(TypeRef, usize),
    /// `None` is a null entry, which only the text format has.
    StringArray(Vec<Option<Text>>),
    ArrayList(usize),
    /// How many key and value pairs.
    Hashtable(usize),
    HybridDictionary(usize),
    Type(TypeRef),
    /// A `System.Web.UI.WebControls.Unit`: value and unit type.
    Unit(f64, i32),
    /// The hashes of an event validation store (ASP.NET 4.5 and later).
    EventValidation(Vec<[u8; 16]>),
    /// A string that joins the string table.
    IndexedAdd(Text),
    /// A string of the string table, and its text when the table has it.
    Indexed(u8, Option<Text>),
    /// A value written as text by its type's converter.
    Formatted(TypeRef, Text),
    /// A `BinaryFormatter` stream, kept as bytes.
    Binary(Vec<u8>),
    /// An array of `len` entries of which only those at `at` are set.
    Sparse {
        ty: TypeRef,
        len: i32,
        at: Vec<i32>,
    },
}

/// A value and all the values below it, in the order the data has them:
/// each value is followed by its children. Nothing here calls itself, so
/// reading, writing, copying and comparing a tree need the same small
/// stack however deep the data nests.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct Tree {
    nodes: Vec<Node>,
    /// For each value, the index just past the last value below it.
    end: Vec<usize>,
}

/// A place in a tree: the index of the child to take at each level.
pub type Path = [usize];

/// Path text as tools and the command line give it: "0.2.1"; "" is the root.
pub fn parse_path(text: &str) -> Result<Vec<usize>, ViewStateError> {
    let text = text.trim();
    if text.is_empty() || text == "root" {
        return Ok(Vec::new());
    }
    text.split('.')
        .map(|p| {
            p.parse()
                .map_err(|_| edit_error(format!("'{text}' is not a path such as 0.2.1")))
        })
        .collect()
}

pub fn path_text(path: &Path) -> String {
    path.iter()
        .map(usize::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

fn hex(bytes: &[u8]) -> String {
    util::hex_encode(bytes)
}

fn number<T: std::str::FromStr>(text: &str, what: &str) -> Result<T, ViewStateError> {
    text.trim()
        .parse()
        .map_err(|_| edit_error(format!("'{text}' is not {what}")))
}

impl Node {
    /// The name of the value's kind, as the tree shows it.
    pub fn kind(&self) -> &'static str {
        match self {
            Node::Null => "Null",
            Node::EmptyString | Node::String(_) => "String",
            Node::Zero | Node::Int32(_) => "Int32",
            Node::True | Node::False => "Boolean",
            Node::EmptyColor | Node::Color(_) => "Color",
            Node::EmptyUnit | Node::Unit(..) => "Unit",
            Node::Int16(_) => "Int16",
            Node::Byte(_) => "Byte",
            Node::Char(_) => "Char",
            Node::DateTime(_) => "DateTime",
            Node::Double(_) => "Double",
            Node::Single(_) => "Single",
            Node::KnownColor(_) => "KnownColor",
            Node::Enum(..) => "Enum",
            Node::Pair => "Pair",
            Node::Triplet => "Triplet",
            Node::Array(..) => "Array",
            Node::StringArray(_) => "String[]",
            Node::ArrayList(_) => "ArrayList",
            Node::Hashtable(_) => "Hashtable",
            Node::HybridDictionary(_) => "HybridDictionary",
            Node::Type(_) => "Type",
            Node::EventValidation(_) => "EventValidationStore",
            Node::IndexedAdd(_) | Node::Indexed(..) => "IndexedString",
            Node::Formatted(..) => "Formatted",
            Node::Binary(_) => "BinaryFormatter",
            Node::Sparse { .. } => "SparseArray",
        }
    }

    /// The type a value carries, for the tree's label.
    pub fn type_name(&self) -> Option<String> {
        match self {
            Node::Enum(t, _)
            | Node::Array(t, _)
            | Node::Type(t)
            | Node::Formatted(t, _)
            | Node::Sparse { ty: t, .. } => Some(t.shown()),
            _ => None,
        }
    }

    /// How many values hang below this one.
    pub fn child_count(&self) -> usize {
        match self {
            Node::Pair => 2,
            Node::Triplet => 3,
            Node::Array(_, n) | Node::ArrayList(n) => *n,
            Node::Hashtable(n) | Node::HybridDictionary(n) => n * 2,
            Node::Sparse { at, .. } => at.len(),
            _ => 0,
        }
    }

    /// How many entries a value lists that are not values of their own:
    /// the strings of a string array, the hashes of a validation store.
    pub fn entry_count(&self) -> usize {
        match self {
            Node::StringArray(v) => v.len(),
            Node::EventValidation(v) => v.len(),
            _ => 0,
        }
    }

    /// What child `i` is called in its parent: "key", "value", an array
    /// index.
    pub fn child_label(&self, i: usize) -> String {
        match self {
            Node::Hashtable(_) | Node::HybridDictionary(_) => {
                if i.is_multiple_of(2) { "key" } else { "value" }.to_string()
            }
            Node::Sparse { at, .. } => at.get(i).map(|at| format!("[{at}]")).unwrap_or_default(),
            Node::Pair => ["first", "second"].get(i).copied().unwrap_or("").into(),
            Node::Triplet => ["first", "second", "third"]
                .get(i)
                .copied()
                .unwrap_or("")
                .into(),
            _ => format!("[{i}]"),
        }
    }

    /// The value as text, for a value that has no children. This is the
    /// text [`Node::set`] takes back.
    pub fn value_text(&self) -> Option<String> {
        Some(match self {
            Node::Null => "null".into(),
            Node::EmptyString => String::new(),
            Node::Zero => "0".into(),
            Node::True => "true".into(),
            Node::False => "false".into(),
            Node::EmptyColor | Node::EmptyUnit => "(empty)".into(),
            Node::Int16(n) => n.to_string(),
            Node::Int32(n) | Node::KnownColor(n) | Node::Enum(_, n) => n.to_string(),
            Node::Byte(n) => n.to_string(),
            Node::Char(c) => c.to_string(),
            Node::String(t) | Node::IndexedAdd(t) | Node::Formatted(_, t) => t.shown().into_owned(),
            Node::Indexed(i, t) => match t {
                Some(t) => t.shown().into_owned(),
                None => format!("(string {i} of the table, not set)"),
            },
            Node::DateTime(n) => n.to_string(),
            Node::Double(n) => n.to_string(),
            Node::Single(n) => n.to_string(),
            Node::Color(n) => format!("{:08X}", *n as u32),
            Node::Unit(v, t) => format!("{v} {t}"),
            Node::Type(t) => t.shown(),
            Node::Binary(b) => hex(b),
            _ => return None,
        })
    }

    /// Whether [`Node::set`] can change this value.
    pub fn editable(&self) -> bool {
        !matches!(
            self,
            Node::Pair
                | Node::Triplet
                | Node::Array(..)
                | Node::StringArray(_)
                | Node::ArrayList(_)
                | Node::Hashtable(_)
                | Node::HybridDictionary(_)
                | Node::Sparse { .. }
                | Node::EventValidation(_)
                | Node::Indexed(..)
                | Node::Type(_)
        )
    }

    /// A new value of a kind named by the user: null, string, int, bool,
    /// int16, byte, char, double, single, datetime or binary (hex).
    pub fn of_kind(kind: &str, text: &str) -> Result<Node, ViewStateError> {
        Ok(match kind.to_ascii_lowercase().as_str() {
            "null" => Node::Null,
            "string" => {
                if text.is_empty() {
                    Node::EmptyString
                } else {
                    Node::String(text.into())
                }
            }
            "int" | "int32" => match number::<i32>(text, "a whole number")? {
                0 => Node::Zero,
                n => Node::Int32(n),
            },
            "bool" | "boolean" => match text.trim().to_ascii_lowercase().as_str() {
                "true" => Node::True,
                "false" => Node::False,
                _ => return Err(edit_error(format!("'{text}' is not true or false"))),
            },
            "int16" => Node::Int16(number(text, "a number from -32768 to 32767")?),
            "byte" => Node::Byte(number(text, "a number from 0 to 255")?),
            "char" => {
                let mut chars = text.chars();
                match (chars.next(), chars.next()) {
                    (Some(c), None) => Node::Char(c),
                    _ => return Err(edit_error("a Char is one character")),
                }
            }
            "double" => Node::Double(number(text, "a number")?),
            "single" => Node::Single(number(text, "a number")?),
            "datetime" => Node::DateTime(number(text, "a DateTime.ToBinary() number")?),
            "binary" | "binaryformatter" => Node::Binary(
                util::hex_decode(text.trim()).map_err(|_| edit_error("the bytes are not hex"))?,
            ),
            other => {
                return Err(edit_error(format!(
                    "'{other}' is not a kind that can be set: null, string, int, bool, int16, byte, char, double, single, datetime or binary"
                )));
            }
        })
    }

    /// Change the value, keeping its kind. A string that becomes empty and
    /// an integer that becomes 0 take the token .NET writes for them.
    pub fn set(&mut self, text: &str) -> Result<(), ViewStateError> {
        let new = match self {
            Node::Null => {
                if text.trim() == "null" {
                    return Ok(());
                }
                return Err(edit_error(
                    "a null has no value: give the kind of the new value",
                ));
            }
            Node::EmptyString | Node::String(_) => Node::of_kind("string", text)?,
            Node::Zero | Node::Int32(_) => Node::of_kind("int", text)?,
            Node::True | Node::False => Node::of_kind("bool", text)?,
            Node::Int16(_) => Node::of_kind("int16", text)?,
            Node::Byte(_) => Node::of_kind("byte", text)?,
            Node::Char(_) => Node::of_kind("char", text)?,
            Node::Double(_) => Node::of_kind("double", text)?,
            Node::Single(_) => Node::of_kind("single", text)?,
            Node::DateTime(_) => Node::of_kind("datetime", text)?,
            Node::Binary(_) => Node::of_kind("binary", text)?,
            Node::KnownColor(_) => Node::KnownColor(number(text, "a whole number")?),
            Node::Enum(t, _) => Node::Enum(t.clone(), number(text, "a whole number")?),
            Node::EmptyColor | Node::Color(_) => match u32::from_str_radix(text.trim(), 16) {
                Ok(n) => Node::Color(n as i32),
                Err(_) => return Err(edit_error("a Color is eight hex digits: AARRGGBB")),
            },
            Node::EmptyUnit | Node::Unit(..) => {
                let (v, t) = text
                    .trim()
                    .split_once(' ')
                    .ok_or_else(|| edit_error("a Unit is a number and a unit type: 12.5 1"))?;
                Node::Unit(number(v, "a number")?, number(t, "a unit type number")?)
            }
            Node::IndexedAdd(_) => {
                if text.is_empty() {
                    return Err(edit_error("a string of the string table cannot be empty"));
                }
                Node::IndexedAdd(text.into())
            }
            Node::Formatted(t, _) => Node::Formatted(t.clone(), text.into()),
            _ => {
                return Err(edit_error(format!(
                    "a {} has no value of its own to set",
                    self.kind()
                )));
            }
        };
        *self = new;
        Ok(())
    }

    fn apply(&mut self, kind: Option<&str>, text: &str) -> Result<(), ViewStateError> {
        match kind {
            Some(kind) => {
                if self.child_count() > 0 {
                    return Err(edit_error(format!(
                        "a {} holds other values and cannot be replaced",
                        self.kind()
                    )));
                }
                *self = Node::of_kind(kind, text)?;
                Ok(())
            }
            None => self.set(text),
        }
    }
}

/// What a path leads to.
enum Target {
    Node(usize),
    /// An entry of the string array at this index.
    Entry(usize, usize),
}

impl Tree {
    /// A tree of one value.
    pub fn leaf(node: Node) -> Tree {
        Tree {
            nodes: vec![node],
            end: vec![1],
        }
    }

    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// The values in the order of the data: each before its children.
    pub fn nodes(&self) -> &[Node] {
        &self.nodes
    }

    fn target(&self, path: &Path) -> Option<Target> {
        let mut i = 0;
        self.nodes.first()?;
        for (level, &c) in path.iter().enumerate() {
            let node = &self.nodes[i];
            if c >= node.child_count() {
                let entry = level + 1 == path.len() && c < node.entry_count();
                return entry.then_some(Target::Entry(i, c));
            }
            i += 1;
            for _ in 0..c {
                i = self.end[i];
            }
        }
        Some(Target::Node(i))
    }

    /// The value at `path`, when the path leads to a value of its own.
    pub fn at(&self, path: &Path) -> Option<&Node> {
        match self.target(path)? {
            Target::Node(i) => self.nodes.get(i),
            Target::Entry(..) => None,
        }
    }

    /// The text of the value or entry at `path`.
    pub fn text_at(&self, path: &Path) -> Option<String> {
        match self.target(path)? {
            Target::Node(i) => self.nodes[i].value_text(),
            Target::Entry(i, e) => match &self.nodes[i] {
                Node::StringArray(v) => Some(match &v[e] {
                    Some(t) => t.shown().into_owned(),
                    None => "null".into(),
                }),
                Node::EventValidation(v) => Some(hex(&v[e])),
                _ => None,
            },
        }
    }

    /// Change the value at `path`: to a new value of `kind`, or, without
    /// one, to `text` in the kind it has.
    pub fn set_at(
        &mut self,
        path: &Path,
        kind: Option<&str>,
        text: &str,
    ) -> Result<(), ViewStateError> {
        let missing = || edit_error(format!("there is no value at path '{}'", path_text(path)));
        match self.target(path).ok_or_else(missing)? {
            Target::Node(i) => self.nodes[i].apply(kind, text),
            Target::Entry(i, e) => match &mut self.nodes[i] {
                Node::StringArray(items) => {
                    items[e] = match kind.map(str::to_ascii_lowercase).as_deref() {
                        None | Some("string") => Some(text.into()),
                        Some("null") => None,
                        Some(_) => return Err(edit_error("a string array holds strings only")),
                    };
                    Ok(())
                }
                _ => Err(edit_error("the hashes of a validation store cannot be set")),
            },
        }
    }

    /// The whole tree as rows, parents before children. `closed` says
    /// which paths' children are left out.
    pub fn rows(&self, closed: &dyn Fn(&Path) -> bool) -> Vec<Row> {
        self.rows_up_to(usize::MAX, closed).0
    }

    /// [`Tree::rows`], stopping once `max` rows are passed; whether it
    /// stopped before the end.
    pub fn rows_up_to(&self, max: usize, closed: &dyn Fn(&Path) -> bool) -> (Vec<Row>, bool) {
        let mut out = Vec::new();
        // The open parents: (index, which child comes next).
        let mut open: Vec<(usize, usize)> = Vec::new();
        let mut path: Vec<usize> = Vec::new();
        let mut i = 0;
        while i < self.nodes.len() {
            if out.len() >= max {
                return (out, true);
            }
            let node = &self.nodes[i];
            let children = node.child_count();
            let entries = node.entry_count();
            out.push(Row {
                depth: path.len(),
                label: open
                    .last()
                    .map(|&(parent, next)| self.nodes[parent].child_label(next))
                    .unwrap_or_default(),
                kind: node.kind(),
                type_name: node.type_name(),
                value: if children + entries == 0 {
                    node.value_text().map(clipped)
                } else {
                    None
                },
                children: children + entries,
                editable: node.editable(),
                path: path.clone(),
            });
            let shut = children + entries > 0 && closed(&path);
            if entries > 0 && !shut {
                self.entry_rows(i, &path, &mut out);
            }
            if children > 0 && !shut {
                open.push((i, 0));
                path.push(0);
                i += 1;
                continue;
            }
            // This value and all below it are done: on to what follows,
            // which may be the next child of a parent further up.
            i = self.end[i];
            while let Some((parent, next)) = open.last_mut() {
                *next += 1;
                if *next < self.nodes[*parent].child_count() {
                    if let Some(last) = path.last_mut() {
                        *last = *next;
                    }
                    break;
                }
                open.pop();
                path.pop();
            }
        }
        (out, false)
    }

    fn entry_rows(&self, i: usize, path: &Path, out: &mut Vec<Row>) {
        let row = |e: usize, kind, value: String, editable| {
            let mut p = path.to_vec();
            p.push(e);
            Row {
                depth: p.len(),
                path: p,
                label: format!("[{e}]"),
                kind,
                type_name: None,
                value: Some(clipped(value)),
                children: 0,
                editable,
            }
        };
        match &self.nodes[i] {
            Node::StringArray(items) => {
                for (e, item) in items.iter().enumerate() {
                    out.push(match item {
                        Some(t) => row(e, "String", t.shown().into_owned(), true),
                        None => row(e, "Null", "null".into(), true),
                    });
                }
            }
            Node::EventValidation(hashes) => {
                for (e, h) in hashes.iter().enumerate() {
                    out.push(row(e, "Hash", hex(h), false));
                }
            }
            _ => {}
        }
    }
}

/// Builds a [`Tree`] as a reader meets its values.
#[derive(Default)]
struct Builder {
    tree: Tree,
    /// The values still waiting for children, outermost first.
    open: Vec<usize>,
}

impl Builder {
    /// Add a value; `at` is where the data has it.
    fn push(&mut self, node: Node) -> Result<usize, ViewStateError> {
        if self.tree.nodes.len() >= MAX_NODES {
            return Err(ViewStateError::TooManyNodes);
        }
        let i = self.tree.nodes.len();
        self.tree.nodes.push(node);
        self.tree.end.push(i + 1);
        Ok(i)
    }

    /// Add a value whose children follow.
    fn open(&mut self, node: Node, at: usize) -> Result<usize, ViewStateError> {
        if self.open.len() >= MAX_DEPTH {
            return Err(ViewStateError::TooDeep(at));
        }
        let i = self.push(node)?;
        self.open.push(i);
        Ok(i)
    }

    /// The innermost open value has all its children.
    fn close(&mut self) -> Option<usize> {
        let i = self.open.pop()?;
        self.tree.end[i] = self.tree.nodes.len();
        Some(i)
    }
}

/// One line of the tree as a table shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub path: Vec<usize>,
    pub depth: usize,
    /// What the value is called in its parent.
    pub label: String,
    pub kind: &'static str,
    /// The type it names, if it names one.
    pub type_name: Option<String>,
    /// Its text, for a value without children.
    pub value: Option<String>,
    pub children: usize,
    pub editable: bool,
}

/// Longest value text a row carries; the rest is cut off with a mark.
pub const ROW_TEXT_MAX: usize = 2_000;

fn clipped(mut text: String) -> String {
    if text.len() > ROW_TEXT_MAX {
        let mut cut = ROW_TEXT_MAX;
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        text.truncate(cut);
        text.push('…');
    }
    text
}

/// The tree as indented text, one value a line, each with its path.
pub fn outline(tree: &Tree) -> String {
    let mut out = String::new();
    for row in tree.rows(&|_| false) {
        out.push_str(&"  ".repeat(row.depth));
        if row.path.is_empty() {
            out.push_str("(root) ");
        } else {
            out.push_str(&format!("{} ", path_text(&row.path)));
        }
        if !row.label.is_empty() && !row.label.starts_with('[') {
            out.push_str(&format!("{}: ", row.label));
        }
        out.push_str(row.kind);
        if let Some(t) = &row.type_name {
            out.push_str(&format!(" of {t}"));
        }
        match &row.value {
            Some(v) if row.kind == "String" || row.kind == "IndexedString" => {
                out.push_str(&format!(" {v:?}"));
            }
            Some(v) => out.push_str(&format!(" {v}")),
            None => out.push_str(&format!(" ({})", row.children)),
        }
        out.push('\n');
    }
    out
}

/// Most rows [`rows_json`] gives.
pub const JSON_ROWS_MAX: usize = 20_000;

/// The tree as JSON rows: path, kind, and value or number of children; and
/// whether rows past [`JSON_ROWS_MAX`] were left out.
pub fn rows_json(tree: &Tree) -> (serde_json::Value, bool) {
    let (rows, cut) = tree.rows_up_to(JSON_ROWS_MAX, &|_| false);
    let rows = rows
        .into_iter()
        .map(|r| {
            let mut o = serde_json::json!({"path": path_text(&r.path), "kind": r.kind});
            if !r.label.is_empty() {
                o["name"] = r.label.into();
            }
            if let Some(t) = r.type_name {
                o["type"] = t.into();
            }
            match r.value {
                Some(v) => o["value"] = v.into(),
                None => o["children"] = r.children.into(),
            }
            o
        })
        .collect();
    (rows, cut)
}

// ------------------------------------------------------------ binary format

struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
    /// Names of the types named so far; `None` where the name is not text.
    types: Vec<Option<String>>,
    /// The string table: 255 places, filled in turn, then from the start.
    strings: Vec<Option<Text>>,
    next_string: usize,
}

/// Places in the string table (`Byte.MaxValue`).
const STRING_TABLE: usize = 255;

impl<'a> Reader<'a> {
    fn new(b: &'a [u8], pos: usize) -> Self {
        Reader {
            b,
            pos,
            types: KNOWN_TYPES.iter().map(|t| Some((*t).to_string())).collect(),
            strings: Vec::new(),
            next_string: 0,
        }
    }

    fn left(&self) -> usize {
        self.b.len() - self.pos
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], ViewStateError> {
        if self.left() < n {
            return Err(ViewStateError::Truncated(self.b.len()));
        }
        let s = &self.b[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    fn byte(&mut self) -> Result<u8, ViewStateError> {
        Ok(self.take(1)?[0])
    }

    fn fixed<const N: usize>(&mut self) -> Result<[u8; N], ViewStateError> {
        let mut out = [0; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    /// `BinaryReader.Read7BitEncodedInt`: at most five bytes.
    fn int(&mut self) -> Result<i32, ViewStateError> {
        let at = self.pos;
        let (mut n, mut shift) = (0u32, 0);
        loop {
            if shift == 35 {
                return Err(ViewStateError::BadNumber(at));
            }
            let c = self.byte()?;
            n |= u32::from(c & 0x7f) << shift;
            shift += 7;
            if c & 0x80 == 0 {
                return Ok(n as i32);
            }
        }
    }

    /// A count of things that each take at least `each` bytes: negative is
    /// an error, and so is more than the bytes left can hold, which is what
    /// keeps a count from deciding how much is allocated.
    fn count(&mut self, each: usize) -> Result<usize, ViewStateError> {
        let at = self.pos;
        let n = usize::try_from(self.int()?).map_err(|_| ViewStateError::BadNumber(at))?;
        if n.saturating_mul(each) > self.left() {
            return Err(ViewStateError::Truncated(self.b.len()));
        }
        Ok(n)
    }

    fn string(&mut self) -> Result<Text, ViewStateError> {
        let n = self.count(1)?;
        Ok(Text(self.take(n)?.to_vec()))
    }

    /// `BinaryReader.ReadChar` with UTF-8: one character of one to four
    /// bytes.
    fn char(&mut self) -> Result<char, ViewStateError> {
        let at = self.pos;
        let first = self.byte()?;
        let more = match first {
            0..=0x7f => 0,
            0xc0..=0xdf => 1,
            0xe0..=0xef => 2,
            0xf0..=0xf7 => 3,
            _ => return Err(ViewStateError::Syntax(at, "a Char is not UTF-8")),
        };
        self.take(more)?;
        std::str::from_utf8(&self.b[at..self.pos])
            .ok()
            .and_then(|s| s.chars().next())
            .ok_or(ViewStateError::Syntax(at, "a Char is not UTF-8"))
    }

    fn type_ref(&mut self) -> Result<TypeRef, ViewStateError> {
        let at = self.pos;
        match self.byte()? {
            43 => {
                let i = self.int()?;
                let name = usize::try_from(i)
                    .ok()
                    .and_then(|i| self.types.get(i))
                    .ok_or(ViewStateError::BadTypeRef(at))?;
                Ok(TypeRef::Index(i, name.clone()))
            }
            token @ (41 | 42) => {
                let name = self.string()?;
                self.types.push(String::from_utf8(name.0.clone()).ok());
                Ok(if token == 41 {
                    TypeRef::Name(name)
                } else {
                    TypeRef::LocalName(name)
                })
            }
            token => Err(ViewStateError::UnknownToken { at, token }),
        }
    }

    /// The root value and everything below it. A loop, not a function
    /// that calls itself: `left` holds, for each open value, how many of
    /// its children are still to come.
    fn tree(&mut self) -> Result<Tree, ViewStateError> {
        let mut b = Builder::default();
        let mut left: Vec<usize> = Vec::new();
        loop {
            // A sparse array names the place of each item before it.
            if let Some(&parent) = b.open.last()
                && let Node::Sparse { len, .. } = &b.tree.nodes[parent]
            {
                let (len, index_at) = (*len, self.pos);
                let i = self.int()?;
                if i < 0 || i >= len {
                    return Err(ViewStateError::BadNumber(index_at));
                }
                if let Node::Sparse { at, .. } = &mut b.tree.nodes[parent] {
                    at.push(i);
                }
            }
            let at = self.pos;
            let (node, children) = match self.byte()? {
                15 => (Node::Pair, 2),
                16 => (Node::Triplet, 3),
                20 => {
                    let ty = self.type_ref()?;
                    let n = self.count(1)?;
                    (Node::Array(ty, n), n)
                }
                22 => {
                    let n = self.count(1)?;
                    (Node::ArrayList(n), n)
                }
                23 => {
                    let n = self.count(2)?;
                    (Node::Hashtable(n), n * 2)
                }
                24 => {
                    let n = self.count(2)?;
                    (Node::HybridDictionary(n), n * 2)
                }
                60 => {
                    let ty = self.type_ref()?;
                    let len_at = self.pos;
                    let len = self.int()?;
                    let count = self.count(2)?;
                    if len < 0 || count > len as usize {
                        return Err(ViewStateError::BadNumber(len_at));
                    }
                    let at = Vec::with_capacity(count);
                    (Node::Sparse { ty, len, at }, count)
                }
                token => (self.leaf(token, at)?, 0),
            };
            if children > 0 {
                b.open(node, at)?;
                left.push(children);
                continue;
            }
            b.push(node)?;
            // A value is complete; so is every parent it was the last of.
            loop {
                let Some(n) = left.last_mut() else {
                    return Ok(b.tree);
                };
                *n -= 1;
                if *n > 0 {
                    break;
                }
                left.pop();
                b.close();
            }
        }
    }

    /// A value that holds no other value.
    fn leaf(&mut self, token: u8, at: usize) -> Result<Node, ViewStateError> {
        Ok(match token {
            1 => Node::Int16(i16::from_le_bytes(self.fixed()?)),
            2 => Node::Int32(self.int()?),
            3 => Node::Byte(self.byte()?),
            4 => Node::Char(self.char()?),
            5 => Node::String(self.string()?),
            6 => Node::DateTime(i64::from_le_bytes(self.fixed()?)),
            7 => Node::Double(f64::from_le_bytes(self.fixed()?)),
            8 => Node::Single(f32::from_le_bytes(self.fixed()?)),
            9 => Node::Color(i32::from_le_bytes(self.fixed()?)),
            10 => Node::KnownColor(self.int()?),
            11 => Node::Enum(self.type_ref()?, self.int()?),
            12 => Node::EmptyColor,
            21 => {
                let n = self.count(1)?;
                let mut items = Vec::with_capacity(n);
                for _ in 0..n {
                    items.push(Some(self.string()?));
                }
                Node::StringArray(items)
            }
            25 => Node::Type(self.type_ref()?),
            27 => Node::Unit(
                f64::from_le_bytes(self.fixed()?),
                i32::from_le_bytes(self.fixed()?),
            ),
            28 => Node::EmptyUnit,
            29 => {
                // Version 0 is the only one there is.
                if self.byte()? != 0 {
                    return Err(ViewStateError::Syntax(
                        at,
                        "an event validation store of an unknown version",
                    ));
                }
                let n = self.count(16)?;
                let mut hashes = Vec::with_capacity(n);
                for _ in 0..n {
                    hashes.push(self.fixed()?);
                }
                Node::EventValidation(hashes)
            }
            30 => {
                let s = self.string()?;
                if self.next_string == STRING_TABLE {
                    self.next_string = 0;
                }
                if self.strings.len() <= self.next_string {
                    self.strings.resize(self.next_string + 1, None);
                }
                self.strings[self.next_string] = Some(s.clone());
                self.next_string += 1;
                Node::IndexedAdd(s)
            }
            31 => {
                let i = self.byte()?;
                Node::Indexed(i, self.strings.get(usize::from(i)).cloned().flatten())
            }
            40 => Node::Formatted(self.type_ref()?, self.string()?),
            50 => {
                let n = self.count(1)?;
                Node::Binary(self.take(n)?.to_vec())
            }
            100 => Node::Null,
            101 => Node::EmptyString,
            102 => Node::Zero,
            103 => Node::True,
            104 => Node::False,
            token => return Err(ViewStateError::UnknownToken { at, token }),
        })
    }
}

fn put_int(out: &mut Vec<u8>, n: i32) {
    let mut v = n as u32;
    while v >= 0x80 {
        out.push(v as u8 | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn put_len(out: &mut Vec<u8>, n: usize) -> Result<(), ViewStateError> {
    let n = i32::try_from(n).map_err(|_| edit_error("a value is too long to write"))?;
    put_int(out, n);
    Ok(())
}

fn put_string(out: &mut Vec<u8>, s: &Text) -> Result<(), ViewStateError> {
    put_len(out, s.0.len())?;
    out.extend_from_slice(&s.0);
    Ok(())
}

fn put_type(out: &mut Vec<u8>, t: &TypeRef) -> Result<(), ViewStateError> {
    match t {
        TypeRef::Index(i, _) => {
            out.push(43);
            put_int(out, *i);
        }
        TypeRef::Name(name) => {
            out.push(41);
            put_string(out, name)?;
        }
        TypeRef::LocalName(name) => {
            out.push(42);
            put_string(out, name)?;
        }
    }
    Ok(())
}

/// The tree as the binary format: its values in order, each as its token
/// and what the token carries.
fn put_tree(out: &mut Vec<u8>, tree: &Tree) -> Result<(), ViewStateError> {
    // The open sparse arrays and other parents: (index, children written).
    let mut open: Vec<(usize, usize)> = Vec::new();
    for (i, node) in tree.nodes.iter().enumerate() {
        while open.last().is_some_and(|&(p, _)| tree.end[p] <= i) {
            open.pop();
        }
        if let Some((parent, done)) = open.last_mut() {
            if let Node::Sparse { at, .. } = &tree.nodes[*parent] {
                put_int(out, at.get(*done).copied().unwrap_or(0));
            }
            *done += 1;
        }
        match node {
            Node::Pair => out.push(15),
            Node::Triplet => out.push(16),
            Node::Array(t, n) => {
                out.push(20);
                put_type(out, t)?;
                put_len(out, *n)?;
            }
            Node::ArrayList(n) => {
                out.push(22);
                put_len(out, *n)?;
            }
            Node::Hashtable(n) => {
                out.push(23);
                put_len(out, *n)?;
            }
            Node::HybridDictionary(n) => {
                out.push(24);
                put_len(out, *n)?;
            }
            Node::Sparse { ty, len, at } => {
                out.push(60);
                put_type(out, ty)?;
                put_int(out, *len);
                put_len(out, at.len())?;
            }
            leaf => put_leaf(out, leaf)?,
        }
        if node.child_count() > 0 {
            open.push((i, 0));
        }
    }
    Ok(())
}

fn put_leaf(out: &mut Vec<u8>, node: &Node) -> Result<(), ViewStateError> {
    match node {
        Node::Null => out.push(100),
        Node::EmptyString => out.push(101),
        Node::Zero => out.push(102),
        Node::True => out.push(103),
        Node::False => out.push(104),
        Node::EmptyColor => out.push(12),
        Node::EmptyUnit => out.push(28),
        Node::Int16(n) => {
            out.push(1);
            out.extend(n.to_le_bytes());
        }
        Node::Int32(n) => {
            out.push(2);
            put_int(out, *n);
        }
        Node::Byte(n) => out.extend([3, *n]),
        Node::Char(c) => {
            out.push(4);
            out.extend(c.encode_utf8(&mut [0; 4]).as_bytes());
        }
        Node::String(s) => {
            out.push(5);
            put_string(out, s)?;
        }
        Node::DateTime(n) => {
            out.push(6);
            out.extend(n.to_le_bytes());
        }
        Node::Double(n) => {
            out.push(7);
            out.extend(n.to_le_bytes());
        }
        Node::Single(n) => {
            out.push(8);
            out.extend(n.to_le_bytes());
        }
        Node::Color(n) => {
            out.push(9);
            out.extend(n.to_le_bytes());
        }
        Node::KnownColor(n) => {
            out.push(10);
            put_int(out, *n);
        }
        Node::Enum(t, n) => {
            out.push(11);
            put_type(out, t)?;
            put_int(out, *n);
        }
        Node::StringArray(items) => {
            out.push(21);
            put_len(out, items.len())?;
            for item in items {
                match item {
                    Some(s) => put_string(out, s)?,
                    None => out.push(0),
                }
            }
        }
        Node::Type(t) => {
            out.push(25);
            put_type(out, t)?;
        }
        Node::Unit(v, t) => {
            out.push(27);
            out.extend(v.to_le_bytes());
            out.extend(t.to_le_bytes());
        }
        Node::EventValidation(hashes) => {
            out.extend([29, 0]);
            put_len(out, hashes.len())?;
            for h in hashes {
                out.extend(h);
            }
        }
        Node::IndexedAdd(s) => {
            out.push(30);
            put_string(out, s)?;
        }
        Node::Indexed(i, _) => out.extend([31, *i]),
        Node::Formatted(t, s) => {
            out.push(40);
            put_type(out, t)?;
            put_string(out, s)?;
        }
        Node::Binary(b) => {
            out.push(50);
            put_len(out, b.len())?;
            out.extend_from_slice(b);
        }
        Node::Pair
        | Node::Triplet
        | Node::Array(..)
        | Node::ArrayList(_)
        | Node::Hashtable(_)
        | Node::HybridDictionary(_)
        | Node::Sparse { .. } => {}
    }
    Ok(())
}

// ------------------------------------------------------------ whole values

/// Which serializer wrote the data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    /// `ObjectStateFormatter`: ASP.NET 2.0 and later.
    Binary,
    /// The text `LosFormatter` of ASP.NET 1.x.
    Text,
}

impl Format {
    pub fn label(self) -> &'static str {
        match self {
            Format::Binary => "ObjectStateFormatter (ASP.NET 2.0 and later)",
            Format::Text => "LosFormatter text (ASP.NET 1.x)",
        }
    }
}

/// A hash a MAC can be made with (`machineKey validation`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MacAlg {
    Md5,
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl MacAlg {
    pub const ALL: [MacAlg; 5] = [
        MacAlg::Sha1,
        MacAlg::Sha256,
        MacAlg::Sha384,
        MacAlg::Sha512,
        MacAlg::Md5,
    ];

    /// The name `machineKey validation="..."` uses.
    pub fn label(self) -> &'static str {
        match self {
            MacAlg::Md5 => "MD5",
            MacAlg::Sha1 => "SHA1",
            MacAlg::Sha256 => "HMACSHA256",
            MacAlg::Sha384 => "HMACSHA384",
            MacAlg::Sha512 => "HMACSHA512",
        }
    }

    /// How many bytes its MAC is.
    pub fn mac_len(self) -> usize {
        match self {
            MacAlg::Md5 => 16,
            MacAlg::Sha1 => 20,
            MacAlg::Sha256 => 32,
            MacAlg::Sha384 => 48,
            MacAlg::Sha512 => 64,
        }
    }

    pub fn by_name(name: &str) -> Option<MacAlg> {
        let n = name.trim().to_ascii_uppercase().replace(['-', '_'], "");
        let bare = |s: &str| s.trim_start_matches("HMAC").to_string();
        MacAlg::ALL
            .into_iter()
            .find(|a| bare(a.label()) == bare(&n))
    }

    /// The algorithm a MAC of `len` bytes was made with, when a length
    /// names one.
    pub fn by_len(len: usize) -> Option<MacAlg> {
        MacAlg::ALL.into_iter().find(|a| a.mac_len() == len)
    }
}

/// What a MAC is made with.
#[derive(Clone, PartialEq, Eq)]
pub struct MacKey {
    pub alg: MacAlg,
    /// `machineKey validationKey`, as bytes.
    pub key: Vec<u8>,
    /// The page's `__VIEWSTATEGENERATOR`.
    pub generator: Option<u32>,
    /// The page's `ViewStateUserKey`, when it sets one.
    pub user_key: Option<String>,
}

/// Never prints the key.
impl std::fmt::Debug for MacKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MacKey")
            .field("alg", &self.alg)
            .finish_non_exhaustive()
    }
}

impl MacKey {
    /// `validationKey` as the configuration file spells it: hex.
    pub fn from_hex(
        alg: MacAlg,
        key_hex: &str,
        generator_hex: &str,
        user_key: &str,
    ) -> Result<MacKey, ViewStateError> {
        let key = util::hex_decode(key_hex.trim())
            .ok()
            .filter(|k| !k.is_empty())
            .ok_or_else(|| edit_error("the validation key is hex text, as in machineKey"))?;
        let generator = match generator_hex.trim() {
            "" => None,
            g => Some(u32::from_str_radix(g, 16).map_err(|_| {
                edit_error("the generator is up to eight hex digits, as in __VIEWSTATEGENERATOR")
            })?),
        };
        Ok(MacKey {
            alg,
            key,
            generator,
            user_key: (!user_key.is_empty()).then(|| user_key.to_string()),
        })
    }

    /// The bytes the page adds to the data before hashing
    /// (`ObjectStateFormatter.GetMacKeyModifier`): the generator, low byte
    /// first, then the user key as UTF-16.
    fn modifier(&self) -> Vec<u8> {
        let mut m = Vec::new();
        if self.generator.is_some() || self.user_key.is_some() {
            m.extend(self.generator.unwrap_or(0).to_le_bytes());
        }
        if let Some(user) = &self.user_key {
            m.extend(user.encode_utf16().flat_map(u16::to_le_bytes));
        }
        m
    }

    /// The MAC of `data` (`MachineKeySection.HashData`). The HMACs hash the
    /// data and then the modifier. MD5 is not keyed: it hashes the data,
    /// then the key, then as many zero bytes as the modifier is long,
    /// because that code copies the key over the modifier.
    pub fn mac(&self, data: &[u8]) -> Vec<u8> {
        let modifier = self.modifier();
        let mut all = data.to_vec();
        if self.alg == MacAlg::Md5 {
            all.extend_from_slice(&self.key);
            all.resize(all.len() + modifier.len(), 0);
            return webprobe_support::hash_list::by_label("MD5")
                .and_then(|spec| webprobe_support::hash_list::digest(spec, &all).ok())
                .unwrap_or_default();
        }
        all.extend_from_slice(&modifier);
        use webprobe_support::jwt::{hmac_for, hmac_sha1};
        match self.alg {
            MacAlg::Sha1 | MacAlg::Md5 => hmac_sha1(&self.key, &all),
            MacAlg::Sha256 => hmac_for("HS256", &self.key, &all).unwrap_or_default(),
            MacAlg::Sha384 => hmac_for("HS384", &self.key, &all).unwrap_or_default(),
            MacAlg::Sha512 => hmac_for("HS512", &self.key, &all).unwrap_or_default(),
        }
    }
}

/// What follows the serialized data in a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protection {
    /// Nothing: the server accepts a changed value.
    NoMac,
    /// A MAC of this many bytes.
    Mac(usize),
    /// Bytes that are not the length of any MAC.
    Unknown(usize),
}

impl Protection {
    pub fn of(trailer: usize) -> Protection {
        match trailer {
            0 => Protection::NoMac,
            n if MacAlg::by_len(n).is_some() => Protection::Mac(n),
            n => Protection::Unknown(n),
        }
    }

    pub fn sentence(self) -> String {
        match self {
            Protection::NoMac => {
                "Not protected: no MAC follows the data, so the server accepts a changed value."
                    .into()
            }
            Protection::Mac(n) => format!(
                "Protected by a MAC of {n} bytes ({}). A changed value is refused unless it is signed with the validation key.",
                MacAlg::by_len(n).map_or("", MacAlg::label)
            ),
            Protection::Unknown(1) => {
                "1 byte follows the data. That is not the length of a MAC.".into()
            }
            Protection::Unknown(n) => {
                format!("{n} bytes follow the data. That is not the length of a MAC.")
            }
        }
    }
}

/// What to put after the data when a value is written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Seal {
    /// The bytes that were there, unchanged.
    Keep,
    /// Nothing.
    Remove,
    /// A new MAC.
    Sign(MacKey),
}

/// A value that was read.
#[derive(Clone, Debug, PartialEq)]
pub struct ViewState {
    pub format: Format,
    pub tree: Tree,
    /// The bytes after the serialized data.
    pub trailer: Vec<u8>,
    /// The serialized data as it came.
    data: Vec<u8>,
}

impl ViewState {
    pub fn protection(&self) -> Protection {
        Protection::of(self.trailer.len())
    }

    /// The tree as bytes.
    pub fn encode(&self) -> Result<Vec<u8>, ViewStateError> {
        match self.format {
            Format::Binary => {
                let mut out = vec![0xff, 0x01];
                put_tree(&mut out, &self.tree)?;
                Ok(out)
            }
            Format::Text => text::write(&self.tree),
        }
    }

    /// Whether writing the unchanged tree gives the bytes that were read.
    /// It does unless the sender spelled a number the long way.
    pub fn writes_back_exactly(&self) -> bool {
        self.encode().is_ok_and(|b| b == self.data)
    }

    /// Whether `key` made the MAC this value came with.
    pub fn verify(&self, key: &MacKey) -> bool {
        !self.trailer.is_empty() && key.mac(&self.data) == self.trailer
    }

    /// The first algorithm for which `key` made the MAC.
    pub fn verify_any(&self, key: &MacKey) -> Option<MacAlg> {
        MacAlg::ALL
            .into_iter()
            .filter(|a| a.mac_len() == self.trailer.len())
            .find(|a| {
                self.verify(&MacKey {
                    alg: *a,
                    ..key.clone()
                })
            })
    }

    /// The value as the form field holds it: Base64 of the tree and what
    /// `seal` puts after it.
    pub fn value(&self, seal: &Seal) -> Result<String, ViewStateError> {
        let mut out = self.encode()?;
        match seal {
            Seal::Keep => out.extend_from_slice(&self.trailer),
            Seal::Remove => {}
            Seal::Sign(key) => {
                let mac = key.mac(&out);
                out.extend(mac);
            }
        }
        Ok(util::b64_encode(&out))
    }
}

/// What a field's value turned out to be.
#[derive(Clone, Debug, PartialEq)]
pub enum Reading {
    State(Box<ViewState>),
    /// Base64 of bytes that are neither format: encrypted, most likely.
    Opaque {
        bytes: usize,
    },
    /// One of the formats, with a fault in it.
    Broken {
        format: Format,
        error: ViewStateError,
    },
    /// Not Base64, empty or too large.
    Unreadable(ViewStateError),
}

impl Reading {
    pub fn state(&self) -> Option<&ViewState> {
        match self {
            Reading::State(s) => Some(s),
            _ => None,
        }
    }

    /// One sentence on what the value is and how it is protected.
    pub fn sentence(&self, page_says_encrypted: bool) -> String {
        match self {
            Reading::State(s) => s.protection().sentence(),
            Reading::Opaque { bytes } => {
                if page_says_encrypted {
                    format!(
                        "Encrypted: the page sends __VIEWSTATEENCRYPTED, and the {bytes} bytes are not readable ViewState. It cannot be read or changed without the decryption key."
                    )
                } else {
                    format!(
                        "Probably encrypted: the {bytes} bytes are not readable ViewState. ASP.NET 4.5 and later encrypts ViewState whenever it protects it. It cannot be read or changed without the decryption key."
                    )
                }
            }
            Reading::Broken { format, error } => {
                format!("Looks like {} but does not read: {error}.", format.label())
            }
            Reading::Unreadable(e) => format!("Not readable: {e}."),
        }
    }
}

/// Whether the passive check "ASP.NET ViewState without MAC enabled" would
/// report this value: its reader accepts it and finds no MAC.
pub fn scanner_reports(value: &str) -> bool {
    mac::without_mac(value.as_bytes())
}

/// Read a field's value: the Base64 text, already URL-decoded.
pub fn read(value: &str) -> Reading {
    let value = value.trim();
    if value.is_empty() {
        return Reading::Unreadable(ViewStateError::Empty);
    }
    // Four characters of Base64 make three bytes.
    if value.len() / 4 * 3 > MAX_BYTES + 3 {
        return Reading::Unreadable(ViewStateError::TooLarge);
    }
    let Ok(bytes) = util::b64_decode(value) else {
        return Reading::Unreadable(ViewStateError::NotBase64);
    };
    read_bytes(&bytes)
}

/// Read the bytes behind a field's Base64.
pub fn read_bytes(bytes: &[u8]) -> Reading {
    if bytes.is_empty() {
        return Reading::Unreadable(ViewStateError::Empty);
    }
    if bytes.len() > MAX_BYTES {
        return Reading::Unreadable(ViewStateError::TooLarge);
    }
    let (format, read) = if bytes.starts_with(&[0xff, 0x01]) {
        let mut r = Reader::new(bytes, 2);
        (Format::Binary, r.tree().map(|tree| (tree, r.pos)))
    } else if text::looks_like(bytes) {
        (Format::Text, text::read(bytes))
    } else {
        return Reading::Opaque { bytes: bytes.len() };
    };
    match read {
        Ok((tree, end)) => Reading::State(Box::new(ViewState {
            format,
            tree,
            trailer: bytes[end..].to_vec(),
            data: bytes[..end].to_vec(),
        })),
        Err(error) => Reading::Broken { format, error },
    }
}
