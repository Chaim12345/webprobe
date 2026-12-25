//! The text format of ASP.NET 1.x's `LosFormatter`: `t<a;b;c>` a triplet,
//! `p<a;b>` a pair, `l<a;b;>` a list, `h<k;v;>` a hash table, `i<5>` an
//! integer, `o<t>` a boolean, `b<...>` Base64 of a binary stream, `@<a;b;>`
//! strings, `@Type<a;b;>` an array, `Type<text>` a value written by its
//! type's converter, and anything else a string. A backslash takes the next
//! byte as it is, `\e` is the empty string, and an empty place is null.
//!
//! The reader is stricter than the passive check's (which follows Burp): a
//! separator must be where the grammar puts it, and a number must be one.

use webprobe_support::util;

use super::{Builder, Node, Text, Tree, TypeRef, ViewStateError, edit_error};

/// Whether the bytes are in this format: a one-letter name and `<`.
pub fn looks_like(b: &[u8]) -> bool {
    b.len() > 1 && b[1] == b'<'
}

struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}

/// A word, and whether it was spelled `\e`.
struct Word {
    text: Vec<u8>,
    empty_mark: bool,
}

/// A value whose members are being read.
enum Frame {
    /// A pair or triplet: how many members it has, and how many are read.
    Fixed(usize, usize),
    /// A list or array: how many items are read.
    List(usize),
    /// A hash table: how many pairs are read, and whether a value is due.
    Hash(usize, bool),
}

impl Reader<'_> {
    fn at(&self) -> Result<u8, ViewStateError> {
        self.b
            .get(self.pos)
            .copied()
            .ok_or(ViewStateError::Truncated(self.b.len()))
    }

    /// The text up to `;`, `<` or `>`, or to the end of the data.
    fn word(&mut self) -> Result<Word, ViewStateError> {
        let mut text = Vec::new();
        while let Some(&c) = self.b.get(self.pos) {
            match c {
                b';' | b'<' | b'>' => break,
                b'\\' => {
                    self.pos += 1;
                    let next = self.at()?;
                    if next == b'e' {
                        self.pos += 1;
                        return Ok(Word {
                            text: Vec::new(),
                            empty_mark: true,
                        });
                    }
                    text.push(next);
                }
                _ => text.push(c),
            }
            self.pos += 1;
        }
        Ok(Word {
            text,
            empty_mark: false,
        })
    }

    fn expect(&mut self, c: u8, what: &'static str) -> Result<(), ViewStateError> {
        if self.at()? != c {
            return Err(ViewStateError::Syntax(self.pos, what));
        }
        self.pos += 1;
        Ok(())
    }

    /// The root value and everything below it. A loop, not a function that
    /// calls itself: `frames` holds the values whose members are being
    /// read.
    fn tree(&mut self) -> Result<Tree, ViewStateError> {
        let mut b = Builder::default();
        let mut frames: Vec<Frame> = Vec::new();
        loop {
            // Nothing where a member is due is a null.
            let null = match frames.last() {
                None | Some(Frame::Hash(_, false)) => false,
                Some(Frame::Fixed(n, read)) => {
                    self.at()? == if read + 1 == *n { b'>' } else { b';' }
                }
                Some(Frame::List(_) | Frame::Hash(_, true)) => self.at()? == b';',
            };
            if null {
                b.push(Node::Null)?;
            } else {
                let start = self.pos;
                let word = self.word()?;
                if self.b.get(self.pos) != Some(&b'<') {
                    b.push(if word.empty_mark {
                        Node::EmptyString
                    } else {
                        Node::String(Text(word.text))
                    })?;
                } else {
                    self.pos += 1;
                    let (node, frame) = match word.text.as_slice() {
                        b"p" => (Node::Pair, Frame::Fixed(2, 0)),
                        b"t" => (Node::Triplet, Frame::Fixed(3, 0)),
                        b"l" => (Node::ArrayList(0), Frame::List(0)),
                        b"h" => (Node::Hashtable(0), Frame::Hash(0, false)),
                        [b'@', name @ ..] if !name.is_empty() => {
                            (Node::Array(type_of(name), 0), Frame::List(0))
                        }
                        name => {
                            let leaf = self.leaf(name, start)?;
                            b.push(leaf)?;
                            (Node::Null, Frame::Fixed(0, 0))
                        }
                    };
                    if !matches!(frame, Frame::Fixed(0, _)) {
                        b.open(node, start)?;
                        let empty = !matches!(frame, Frame::Fixed(..)) && self.at()? == b'>';
                        if !empty {
                            frames.push(frame);
                            continue;
                        }
                        self.pos += 1;
                        b.close();
                    }
                }
            }
            // A value is complete: its separator, and the end of every
            // parent it was the last member of.
            loop {
                let done = match frames.last_mut() {
                    None => return Ok(b.tree),
                    Some(Frame::Fixed(n, read)) => {
                        *read += 1;
                        let last = read == n;
                        self.expect(if last { b'>' } else { b';' }, "a separator is missing")?;
                        last.then_some(0)
                    }
                    Some(Frame::List(read)) => {
                        *read += 1;
                        let read = *read;
                        self.expect(b';', "a separator is missing")?;
                        (self.at()? == b'>').then_some(read)
                    }
                    Some(Frame::Hash(pairs, value_due)) => {
                        if *value_due {
                            *pairs += 1;
                        }
                        *value_due = !*value_due;
                        let (pairs, complete) = (*pairs, !*value_due);
                        self.expect(b';', "a separator is missing")?;
                        (complete && self.at()? == b'>').then_some(pairs)
                    }
                };
                let Some(count) = done else {
                    break;
                };
                if !matches!(frames.pop(), Some(Frame::Fixed(..))) {
                    self.pos += 1;
                }
                if let Some(i) = b.close()
                    && let Node::ArrayList(n) | Node::Array(_, n) | Node::Hashtable(n) =
                        &mut b.tree.nodes[i]
                {
                    *n = count;
                }
            }
        }
    }

    /// A value that holds no other value; `name` stood before its `<`.
    fn leaf(&mut self, name: &[u8], start: usize) -> Result<Node, ViewStateError> {
        Ok(match name {
            b"i" => {
                let at = self.pos;
                let digits = self.word()?.text;
                let n = std::str::from_utf8(&digits)
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .ok_or(ViewStateError::BadNumber(at))?;
                self.expect(b'>', "an integer does not end")?;
                Node::Int32(n)
            }
            b"o" => {
                let at = self.pos;
                let node = match self.at()? {
                    b't' => Node::True,
                    b'f' => Node::False,
                    _ => return Err(ViewStateError::Syntax(at, "a boolean is t or f")),
                };
                self.pos += 1;
                self.expect(b'>', "a boolean does not end")?;
                node
            }
            b"@" => {
                let mut items = Vec::new();
                while self.at()? != b'>' {
                    if items.len() >= super::MAX_NODES {
                        return Err(ViewStateError::TooManyNodes);
                    }
                    items.push(if self.at()? == b';' {
                        None
                    } else {
                        Some(Text(self.word()?.text))
                    });
                    self.expect(b';', "a separator is missing")?;
                }
                self.pos += 1;
                Node::StringArray(items)
            }
            b"b" => {
                let at = self.pos;
                let word = self.word()?.text;
                let bytes = std::str::from_utf8(&word)
                    .ok()
                    .and_then(|s| util::b64_decode(s).ok())
                    .ok_or(ViewStateError::Syntax(at, "binary data is not Base64"))?;
                self.expect(b'>', "binary data does not end")?;
                Node::Binary(bytes)
            }
            [] => return Err(ViewStateError::Syntax(start, "a name is missing before <")),
            name => {
                let value = Text(self.word()?.text);
                self.expect(b'>', "a value does not end")?;
                Node::Formatted(type_of(name), value)
            }
        })
    }
}

/// A type as the text names it: a number of the type list, or a name.
fn type_of(name: &[u8]) -> TypeRef {
    match std::str::from_utf8(name).ok().and_then(|s| {
        s.bytes()
            .all(|c| c.is_ascii_digit())
            .then(|| s.parse().ok())
            .flatten()
    }) {
        Some(n) => TypeRef::Index(n, None),
        None => TypeRef::Name(Text(name.to_vec())),
    }
}

/// The tree and where it ends in `b`.
pub fn read(b: &[u8]) -> Result<(Tree, usize), ViewStateError> {
    let mut r = Reader { b, pos: 0 };
    let tree = r.tree()?;
    Ok((tree, r.pos))
}

fn put_word(out: &mut Vec<u8>, text: &[u8]) {
    for &c in text {
        if matches!(c, b';' | b'<' | b'>' | b'\\') {
            out.push(b'\\');
        }
        out.push(c);
    }
}

fn put_type(out: &mut Vec<u8>, t: &TypeRef) {
    match t {
        TypeRef::Index(n, _) => out.extend(n.to_string().bytes()),
        TypeRef::Name(name) | TypeRef::LocalName(name) => put_word(out, &name.0),
    }
}

/// A value's own text: all of it, or what opens it when members follow.
fn put_start(out: &mut Vec<u8>, node: &Node) -> Result<(), ViewStateError> {
    match node {
        Node::Null => {}
        Node::EmptyString => out.extend(b"\\e"),
        Node::String(s) => put_word(out, &s.0),
        Node::Zero => out.extend(b"i<0>"),
        Node::Int32(n) => out.extend(format!("i<{n}>").bytes()),
        Node::True => out.extend(b"o<t>"),
        Node::False => out.extend(b"o<f>"),
        Node::Pair => out.extend(b"p<"),
        Node::Triplet => out.extend(b"t<"),
        Node::ArrayList(_) => out.extend(b"l<"),
        Node::Hashtable(_) => out.extend(b"h<"),
        Node::Array(t, _) => {
            out.push(b'@');
            put_type(out, t);
            out.push(b'<');
        }
        Node::StringArray(items) => {
            out.extend(b"@<");
            for item in items {
                match item {
                    None => {}
                    Some(s) if s.0.is_empty() => out.extend(b"\\e"),
                    Some(s) => put_word(out, &s.0),
                }
                out.push(b';');
            }
            out.push(b'>');
        }
        Node::Binary(bytes) => {
            out.extend(b"b<");
            out.extend(util::b64_encode(bytes).bytes());
            out.push(b'>');
        }
        Node::Formatted(t, value) => {
            put_type(out, t);
            out.push(b'<');
            put_word(out, &value.0);
            out.push(b'>');
        }
        other => {
            return Err(edit_error(format!(
                "the ASP.NET 1.x format has no spelling for a {}",
                other.kind()
            )));
        }
    }
    Ok(())
}

pub fn write(tree: &Tree) -> Result<Vec<u8>, ViewStateError> {
    let mut out = Vec::new();
    // The values whose members are being written: (index, members done).
    let mut open: Vec<(usize, usize)> = Vec::new();
    for (i, node) in tree.nodes.iter().enumerate() {
        put_start(&mut out, node)?;
        if node.child_count() > 0 {
            open.push((i, 0));
            continue;
        }
        if matches!(
            node,
            Node::ArrayList(_) | Node::Hashtable(_) | Node::Array(..)
        ) {
            out.push(b'>');
        }
        while let Some((parent, done)) = open.last_mut() {
            *done += 1;
            let total = tree.nodes[*parent].child_count();
            let fixed = matches!(tree.nodes[*parent], Node::Pair | Node::Triplet);
            out.push(if fixed && *done == total { b'>' } else { b';' });
            if *done < total {
                break;
            }
            if !fixed {
                out.push(b'>');
            }
            open.pop();
        }
    }
    Ok(out)
}
