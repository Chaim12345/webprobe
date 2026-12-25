//! A schema written in GraphQL's schema definition language (the type
//! system part of the GraphQL specification, October 2021, section 3), read
//! into the same [`Schema`] an introspection answer gives.
//!
//! The reader keeps what making requests needs: the types with their
//! fields, arguments, input fields, enum values and members, and the three
//! root types. Descriptions, directives and default values are read over.
//! Queries and fragments in the same file are skipped. It is a reader for
//! files that may come from anywhere: nothing in it recurses without a
//! bound, and an error names the line and column.

use std::collections::{BTreeMap, HashMap};

use super::{Arg, Field, GraphqlError, Schema, TypeDef, TypeRef, is_name};

/// How deep `[[[Type]]]` may nest, as for an introspection answer.
const MAX_TYPE_DEPTH: usize = 12;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Token {
    Name(String),
    /// One of `! $ & ( ) : = @ [ ] { | }`, or `.` for `...`.
    Punct(u8),
    /// A string or a block string; its text is not kept.
    Text,
    Number,
    End,
}

impl Token {
    fn shown(&self) -> String {
        match self {
            Token::Name(n) => format!("\"{n}\""),
            Token::Punct(b'.') => "\"...\"".into(),
            Token::Punct(p) => format!("\"{}\"", char::from(*p)),
            Token::Text => "a string".into(),
            Token::Number => "a number".into(),
            Token::End => "the end of the file".into(),
        }
    }
}

struct Reader<'a> {
    text: &'a [u8],
    at: usize,
    /// Where the token in `next` starts.
    token_at: usize,
    next: Token,
}

fn problem_at(text: &[u8], offset: usize, problem: impl Into<String>) -> GraphqlError {
    let before = &text[..offset.min(text.len())];
    let line_start = before
        .iter()
        .rposition(|b| *b == b'\n')
        .map_or(0, |i| i + 1);
    GraphqlError::Sdl {
        line: before.iter().filter(|b| **b == b'\n').count() + 1,
        // Characters, not bytes: UTF-8 continuation bytes do not count.
        column: before[line_start..]
            .iter()
            .filter(|b| (**b & 0xC0) != 0x80)
            .count()
            + 1,
        problem: problem.into(),
    }
}

impl<'a> Reader<'a> {
    fn new(text: &'a [u8]) -> Result<Reader<'a>, GraphqlError> {
        let mut reader = Reader {
            text,
            at: 0,
            token_at: 0,
            next: Token::End,
        };
        reader.advance()?;
        Ok(reader)
    }

    fn problem(&self, problem: impl Into<String>) -> GraphqlError {
        problem_at(self.text, self.token_at, problem)
    }

    fn unexpected(&self, wanted: &str) -> GraphqlError {
        self.problem(format!("{wanted} was expected, not {}", self.next.shown()))
    }

    /// Read the next token into `next`.
    fn advance(&mut self) -> Result<(), GraphqlError> {
        let text = self.text;
        let mut i = self.at;
        loop {
            match text.get(i) {
                Some(b' ' | b'\t' | b'\r' | b'\n' | b',') => i += 1,
                // The byte order mark, anywhere.
                Some(0xEF) if text[i..].starts_with(b"\xEF\xBB\xBF") => i += 3,
                Some(b'#') => {
                    while text.get(i).is_some_and(|b| !matches!(b, b'\r' | b'\n')) {
                        i += 1;
                    }
                }
                _ => break,
            }
        }
        self.token_at = i;
        let Some(&b) = text.get(i) else {
            self.at = i;
            self.next = Token::End;
            return Ok(());
        };
        let (token, end) = match b {
            b'!' | b'$' | b'&' | b'(' | b')' | b':' | b'=' | b'@' | b'[' | b']' | b'{' | b'|'
            | b'}' => (Token::Punct(b), i + 1),
            b'.' if text[i..].starts_with(b"...") => (Token::Punct(b'.'), i + 3),
            b'"' => (Token::Text, self.string_end(i)?),
            b'-' | b'0'..=b'9' => {
                let len = text[i..]
                    .iter()
                    .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'+' | b'.'))
                    .count();
                (Token::Number, i + len)
            }
            b'_' | b'a'..=b'z' | b'A'..=b'Z' => {
                let len = text[i..]
                    .iter()
                    .take_while(|c| c.is_ascii_alphanumeric() || **c == b'_')
                    .count();
                let name = String::from_utf8_lossy(&text[i..i + len]).into_owned();
                (Token::Name(name), i + len)
            }
            _ => {
                return Err(problem_at(
                    text,
                    i,
                    "a character that no schema is written with",
                ));
            }
        };
        self.at = end;
        self.next = token;
        Ok(())
    }

    /// The index after the string that starts at `start`.
    fn string_end(&self, start: usize) -> Result<usize, GraphqlError> {
        let text = self.text;
        let open = || problem_at(text, start, "a string is not closed");
        if text[start..].starts_with(b"\"\"\"") {
            let mut i = start + 3;
            loop {
                if text[i.min(text.len())..].starts_with(b"\\\"\"\"") {
                    i += 4;
                } else if text[i.min(text.len())..].starts_with(b"\"\"\"") {
                    return Ok(i + 3);
                } else if i >= text.len() {
                    return Err(open());
                } else {
                    i += 1;
                }
            }
        }
        let mut i = start + 1;
        loop {
            match text.get(i) {
                None | Some(b'\r' | b'\n') => return Err(open()),
                Some(b'\\') => i += 2,
                Some(b'"') => return Ok(i + 1),
                Some(_) => i += 1,
            }
        }
    }

    fn is(&self, p: u8) -> bool {
        self.next == Token::Punct(p)
    }

    fn word(&self) -> Option<&str> {
        match &self.next {
            Token::Name(n) => Some(n),
            _ => None,
        }
    }

    /// Take `p` when it is next.
    fn take(&mut self, p: u8) -> Result<bool, GraphqlError> {
        if self.is(p) {
            self.advance()?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn expect(&mut self, p: u8) -> Result<(), GraphqlError> {
        if self.take(p)? {
            Ok(())
        } else {
            Err(self.unexpected(&format!("\"{}\"", char::from(p))))
        }
    }

    fn name(&mut self, what: &str) -> Result<String, GraphqlError> {
        match self.word() {
            Some(n) if is_name(n) => {
                let name = n.to_string();
                self.advance()?;
                Ok(name)
            }
            _ => Err(self.unexpected(what)),
        }
    }

    /// A description, when one is next.
    fn description(&mut self) -> Result<(), GraphqlError> {
        if self.next == Token::Text {
            self.advance()?;
        }
        Ok(())
    }

    /// Read over a bracket and what it holds, to the bracket that closes
    /// it: arguments, a default value, a selection set. The brackets are
    /// kept on a list, not on the call stack, so depth costs nothing.
    fn skip_group(&mut self) -> Result<(), GraphqlError> {
        let start = self.token_at;
        let mut open: Vec<u8> = Vec::new();
        loop {
            match self.next {
                Token::Punct(b'(') => open.push(b')'),
                Token::Punct(b'[') => open.push(b']'),
                Token::Punct(b'{') => open.push(b'}'),
                Token::Punct(close @ (b')' | b']' | b'}')) => {
                    if open.pop() != Some(close) {
                        return Err(self.problem(format!(
                            "\"{}\" closes a bracket that is not closed itself",
                            char::from(close)
                        )));
                    }
                    if open.is_empty() {
                        return self.advance();
                    }
                }
                Token::End => return Err(problem_at(self.text, start, "a bracket is not closed")),
                _ => {}
            }
            self.advance()?;
        }
    }

    /// A value: a default, or an argument of a directive.
    fn skip_value(&mut self) -> Result<(), GraphqlError> {
        match self.next {
            Token::Punct(b'[' | b'{') => self.skip_group(),
            Token::Punct(b'$') => {
                self.advance()?;
                self.name("a variable's name").map(|_| ())
            }
            Token::Name(_) | Token::Text | Token::Number => self.advance(),
            _ => Err(self.unexpected("a value")),
        }
    }

    /// `@name(arguments)`, any number of them.
    fn directives(&mut self) -> Result<(), GraphqlError> {
        while self.take(b'@')? {
            self.name("a directive's name")?;
            if self.is(b'(') {
                self.skip_group()?;
            }
        }
        Ok(())
    }

    fn type_ref(&mut self, depth: usize) -> Result<TypeRef, GraphqlError> {
        if depth > MAX_TYPE_DEPTH {
            return Err(self.problem(format!(
                "a list type is nested more than {MAX_TYPE_DEPTH} deep"
            )));
        }
        let inner = if self.take(b'[')? {
            let item = self.type_ref(depth + 1)?;
            self.expect(b']')?;
            TypeRef::List(Box::new(item))
        } else {
            TypeRef::Named(self.name("a type")?)
        };
        Ok(if self.take(b'!')? {
            TypeRef::NonNull(Box::new(inner))
        } else {
            inner
        })
    }

    /// `name: Type = default @directive`: an argument or an input field.
    fn input_value(&mut self) -> Result<Arg, GraphqlError> {
        self.description()?;
        let name = self.name("an argument's or field's name")?;
        self.expect(b':')?;
        let ty = self.type_ref(0)?;
        let has_default = self.take(b'=')?;
        if has_default {
            self.skip_value()?;
        }
        self.directives()?;
        Ok(Arg {
            name,
            ty,
            has_default,
        })
    }

    /// `{ field(arg: T): T ... }`, when a block is next.
    fn fields(&mut self) -> Result<Vec<Field>, GraphqlError> {
        let mut fields = Vec::new();
        if !self.take(b'{')? {
            return Ok(fields);
        }
        while !self.take(b'}')? {
            self.description()?;
            let name = self.name("a field's name")?;
            let mut args = Vec::new();
            if self.take(b'(')? {
                while !self.take(b')')? {
                    args.push(self.input_value()?);
                }
            }
            self.expect(b':')?;
            let ty = self.type_ref(0)?;
            self.directives()?;
            fields.push(Field { name, args, ty });
        }
        Ok(fields)
    }

    /// `implements A & B`, when it is next.
    fn implements(&mut self) -> Result<Vec<String>, GraphqlError> {
        let mut names = Vec::new();
        if self.word() != Some("implements") {
            return Ok(names);
        }
        self.advance()?;
        self.take(b'&')?;
        loop {
            names.push(self.name("an interface's name")?);
            if !self.take(b'&')? {
                return Ok(names);
            }
        }
    }

    /// `A | B | C` after an optional leading bar.
    fn bar_list(&mut self, what: &str) -> Result<Vec<String>, GraphqlError> {
        self.take(b'|')?;
        let mut names = vec![self.name(what)?];
        while self.take(b'|')? {
            names.push(self.name(what)?);
        }
        Ok(names)
    }
}

/// What the file says, before its parts are put together.
#[derive(Default)]
struct Read {
    types: BTreeMap<String, TypeDef>,
    /// The interfaces each type says it implements.
    implements: Vec<(String, Vec<String>)>,
    /// The root types a `schema` block names: query, mutation, subscription.
    roots: [Option<String>; 3],
    schema_block: bool,
}

impl Read {
    /// The type `name` of `kind`, made when it is new. An extension of a
    /// type the file does not define makes it too: a file may hold only a
    /// part of a schema.
    fn entry(
        &mut self,
        reader: &Reader<'_>,
        name: String,
        kind: &str,
        extends: bool,
    ) -> Result<&mut TypeDef, GraphqlError> {
        if let Some(old) = self.types.get(&name) {
            if old.kind != kind {
                return Err(reader.problem(format!(
                    "{name} is defined as two kinds of type, {} and {}",
                    old.kind.to_ascii_lowercase().replace('_', " "),
                    kind.to_ascii_lowercase().replace('_', " ")
                )));
            }
            if !extends {
                return Err(reader.problem(format!("{name} is defined twice")));
            }
        }
        let def = self.types.entry(name).or_default();
        def.kind = kind.to_string();
        Ok(def)
    }
}

/// Add `new` to `old`. One that names what is there already (an extension
/// that defines a field again) takes its place. Each name is looked up
/// once: a generated schema has types with thousands of fields.
fn merge<T>(old: &mut Vec<T>, new: Vec<T>, name: impl Fn(&T) -> &String) {
    let mut places: HashMap<String, usize> = old
        .iter()
        .enumerate()
        .map(|(i, item)| (name(item).clone(), i))
        .collect();
    for item in new {
        match places.get(name(&item)) {
            Some(&at) => old[at] = item,
            None => {
                places.insert(name(&item).clone(), old.len());
                old.push(item);
            }
        }
    }
}

fn schema_block(reader: &mut Reader<'_>, read: &mut Read) -> Result<(), GraphqlError> {
    reader.directives()?;
    read.schema_block = true;
    if !reader.take(b'{')? {
        return Ok(());
    }
    while !reader.take(b'}')? {
        reader.description()?;
        let at = match reader.word() {
            Some("query") => 0,
            Some("mutation") => 1,
            Some("subscription") => 2,
            _ => return Err(reader.unexpected("query, mutation or subscription")),
        };
        reader.advance()?;
        reader.expect(b':')?;
        read.roots[at] = Some(reader.name("a type")?);
    }
    Ok(())
}

/// One type definition or extension, after its keyword.
fn type_definition(
    reader: &mut Reader<'_>,
    read: &mut Read,
    keyword: &str,
    extends: bool,
) -> Result<(), GraphqlError> {
    let name = reader.name("a type's name")?;
    match keyword {
        "scalar" => {
            read.entry(reader, name, "SCALAR", extends)?;
            reader.directives()
        }
        "type" | "interface" => {
            let kind = if keyword == "type" {
                "OBJECT"
            } else {
                "INTERFACE"
            };
            read.entry(reader, name.clone(), kind, extends)?;
            let implements = reader.implements()?;
            reader.directives()?;
            let fields = reader.fields()?;
            if let Some(def) = read.types.get_mut(&name) {
                merge(&mut def.fields, fields, |f| &f.name);
            }
            read.implements.push((name, implements));
            Ok(())
        }
        "union" => {
            read.entry(reader, name.clone(), "UNION", extends)?;
            reader.directives()?;
            if reader.take(b'=')? {
                let members = reader.bar_list("a member type")?;
                if let Some(def) = read.types.get_mut(&name) {
                    for member in members {
                        if !def.possible.contains(&member) {
                            def.possible.push(member);
                        }
                    }
                }
            }
            Ok(())
        }
        "enum" => {
            read.entry(reader, name.clone(), "ENUM", extends)?;
            reader.directives()?;
            if reader.take(b'{')? {
                while !reader.take(b'}')? {
                    reader.description()?;
                    let value = reader.name("an enum value")?;
                    reader.directives()?;
                    if let Some(def) = read.types.get_mut(&name)
                        && !def.values.contains(&value)
                    {
                        def.values.push(value);
                    }
                }
            }
            Ok(())
        }
        _ => {
            read.entry(reader, name.clone(), "INPUT_OBJECT", extends)?;
            reader.directives()?;
            let mut inputs = Vec::new();
            if reader.take(b'{')? {
                while !reader.take(b'}')? {
                    inputs.push(reader.input_value()?);
                }
            }
            if let Some(def) = read.types.get_mut(&name) {
                merge(&mut def.inputs, inputs, |i| &i.name);
            }
            Ok(())
        }
    }
}

/// `directive @name(args) repeatable on A | B`, after its keyword.
fn directive_definition(reader: &mut Reader<'_>) -> Result<(), GraphqlError> {
    reader.expect(b'@')?;
    reader.name("a directive's name")?;
    if reader.take(b'(')? {
        while !reader.take(b')')? {
            reader.input_value()?;
        }
    }
    if reader.word() == Some("repeatable") {
        reader.advance()?;
    }
    if reader.word() != Some("on") {
        return Err(reader.unexpected("\"on\""));
    }
    reader.advance()?;
    reader.bar_list("a directive location").map(|_| ())
}

/// A query, mutation, subscription or fragment: read over.
fn skip_executable(reader: &mut Reader<'_>) -> Result<(), GraphqlError> {
    while !reader.is(b'{') {
        match reader.next {
            Token::End => return Err(reader.unexpected("a selection set")),
            Token::Punct(b'(') => reader.skip_group()?,
            _ => reader.advance()?,
        }
    }
    reader.skip_group()
}

/// Every definition of `text`.
fn read_document(text: &[u8]) -> Result<Read, GraphqlError> {
    let mut reader = Reader::new(text)?;
    let mut read = Read::default();
    loop {
        reader.description()?;
        let keyword = match &reader.next {
            Token::End => break,
            Token::Punct(b'{') => {
                reader.skip_group()?;
                continue;
            }
            Token::Name(word) => word.clone(),
            _ => return Err(reader.unexpected("a definition")),
        };
        reader.advance()?;
        let (keyword, extends) = if keyword == "extend" {
            let word = reader.name("what is extended")?;
            (word, true)
        } else {
            (keyword, false)
        };
        match keyword.as_str() {
            "schema" => schema_block(&mut reader, &mut read)?,
            "scalar" | "type" | "interface" | "union" | "enum" | "input" => {
                type_definition(&mut reader, &mut read, &keyword, extends)?;
            }
            "directive" if !extends => directive_definition(&mut reader)?,
            "query" | "mutation" | "subscription" | "fragment" if !extends => {
                skip_executable(&mut reader)?;
            }
            other => {
                return Err(reader.problem(format!(
                    "\"{other}\" does not start a definition (schema, type, interface, union, enum, input, scalar, directive or extend)"
                )));
            }
        }
    }
    Ok(read)
}

/// The schema `text` defines.
pub(super) fn parse(text: &[u8]) -> Result<Schema, GraphqlError> {
    let mut read = read_document(text)?;
    // An interface's possible types are the object types that implement it.
    for (name, interfaces) in &read.implements {
        if read.types.get(name).is_none_or(|t| t.kind != "OBJECT") {
            continue;
        }
        for interface in interfaces {
            if let Some(def) = read.types.get_mut(interface)
                && def.kind == "INTERFACE"
                && !def.possible.contains(name)
            {
                def.possible.push(name.clone());
            }
        }
    }
    // Without a schema block the root types go by their usual names.
    let root = |at: usize, usual: &str| {
        let named = if read.schema_block {
            read.roots[at].clone()
        } else {
            Some(usual.to_string())
        };
        named.filter(|n| read.types.get(n).is_some_and(|t| t.kind == "OBJECT"))
    };
    let schema = Schema {
        query: root(0, "Query"),
        mutation: root(1, "Mutation"),
        subscription: root(2, "Subscription"),
        types: read.types,
    };
    if schema.types.is_empty() {
        return Err(GraphqlError::NoTypes);
    }
    if schema.query.is_none() && schema.mutation.is_none() && schema.subscription.is_none() {
        return Err(GraphqlError::NoRoots);
    }
    Ok(schema)
}

#[cfg(test)]
mod tests;
