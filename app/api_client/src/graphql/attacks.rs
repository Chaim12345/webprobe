//! Two things a tester does with a schema beyond sending its operations
//! one by one (InQL's attacker and its cycle search).
//!
//! An alias batch is one request that holds one operation many times, each
//! under an alias of its own and with another value for one argument: a
//! list of passwords against a login in a single HTTP request, which a rate
//! limit that counts requests does not see. Nothing here sends it.
//!
//! A cycle is a chain of fields that leads from a type back to itself
//! (`User.posts`, `Post.author`). A query can follow one as deep as the
//! server lets it, which is how a small request gets an expensive answer.
//! The search only reads the schema.

use std::collections::{BTreeSet, HashMap, HashSet};

use serde_json::{Map, Value, json};

use super::{Arg, Built, FIELD_BUDGET, GraphqlError, OperationKind, Schema, TypeDef, TypeRef};

/// The aliases of a batch unless the user asks for another number.
pub const DEFAULT_ALIASES: usize = 10;
/// The most aliases one batch holds.
pub const MAX_ALIASES: usize = 1000;
/// The most cycles that are listed, and the longest one.
pub const MAX_CYCLES: usize = 200;
pub const MAX_CYCLE_LEN: usize = 8;
/// The most steps the search takes: a schema of thousands of types that all
/// name each other has more paths than anyone reads.
const CYCLE_STEPS: usize = 200_000;

/// One operation many times in one request.
#[derive(Clone, Debug, PartialEq)]
pub struct AliasBatch {
    /// The document, its variables, and its name (`<operation>_batch`).
    pub built: Built,
    /// How many times the operation is in it.
    pub aliases: usize,
    /// Values that were given and are not in it, because of the limit.
    pub left_out: usize,
}

/// The "field" of a step from a union or interface to one of its members.
const MEMBER: &str = "... on";

/// Where each type's fields lead: made once for a search, which asks at
/// every step. A type with hundreds of fields would otherwise have its
/// list built again each time.
type Ways<'s> = HashMap<&'s str, Vec<(&'s str, &'s str)>>;

/// One step of a cycle: the field of a type that leads on.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CycleStep {
    pub type_name: String,
    /// The field, or `... on` for a member of a union or interface.
    pub field: String,
}

/// A chain of fields from a type back to itself.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Cycle(pub Vec<CycleStep>);

impl std::fmt::Display for Cycle {
    /// `User.posts > Post.author > User`; a step to a member of a union or
    /// interface reads `Node ... on Folder`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for step in &self.0 {
            if step.field == MEMBER {
                write!(f, "{} {MEMBER} ", step.type_name)?;
            } else {
                write!(f, "{}.{} > ", step.type_name, step.field)?;
            }
        }
        write!(f, "{}", self.0.first().map_or("", |s| s.type_name.as_str()))
    }
}

/// How often a query goes round a cycle unless the user asks for another
/// number, and the deepest a built query is nested.
pub const DEFAULT_ROUNDS: usize = 5;
pub const MAX_CYCLE_DEPTH: usize = 400;

/// Something in a schema whose name says it is worth a look.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PointOfInterest {
    /// What kind of thing the name points at, such as "Credentials".
    pub category: &'static str,
    /// Where: `Type`, `Type.field` or `Type.field(argument)`.
    pub place: String,
}

/// The most points of interest that are listed.
pub const MAX_POINTS_OF_INTEREST: usize = 500;

/// The words that make a name a point of interest, by category. A name is
/// read word by word (`resetToken`, `reset_token`: reset, token), so that
/// `key` is not found in `monkey`.
const INTEREST: &[(&str, &[&str])] = &[
    (
        "Credentials",
        &[
            "password",
            "passwd",
            "pwd",
            "secret",
            "credential",
            "hash",
            "salt",
            "otp",
            "pin",
            "mfa",
        ],
    ),
    (
        "Tokens and keys",
        &[
            "token",
            "key",
            "apikey",
            "jwt",
            "session",
            "cookie",
            "bearer",
            "auth",
            "signature",
        ],
    ),
    (
        "Roles and access",
        &[
            "admin",
            "role",
            "permission",
            "privilege",
            "scope",
            "sudo",
            "impersonate",
            "superuser",
            "acl",
            "owner",
        ],
    ),
    (
        "Personal data",
        &[
            "email", "phone", "ssn", "address", "birth", "birthday", "dob", "passport", "card",
            "iban", "salary",
        ],
    ),
    (
        "Files and paths",
        &[
            "file",
            "filename",
            "path",
            "upload",
            "download",
            "dir",
            "directory",
            "attachment",
            "export",
            "import",
            "backup",
        ],
    ),
    (
        "Addresses the server may call",
        &[
            "url", "uri", "host", "webhook", "callback", "redirect", "endpoint", "proxy", "fetch",
        ],
    ),
    (
        "Debug and internals",
        &[
            "debug", "internal", "test", "trace", "log", "config", "env", "dump", "console",
            "system", "exec", "cmd", "command", "sql", "eval", "script",
        ],
    ),
    (
        "Deletes and resets",
        &[
            "delete", "remove", "destroy", "drop", "reset", "purge", "wipe",
        ],
    ),
];

/// The words of a name, in lower case: split at `_` and where a capital
/// follows a small letter or a digit.
fn words_of(name: &str) -> Vec<String> {
    let mut words = vec![String::new()];
    let mut before: Option<char> = None;
    for c in name.chars() {
        let boundary = c == '_'
            || (c.is_ascii_uppercase()
                && before.is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit()));
        if boundary {
            words.push(String::new());
        }
        if c != '_' {
            let last = words.len() - 1;
            words[last].push(c.to_ascii_lowercase());
        }
        before = Some(c);
    }
    words.retain(|w| !w.is_empty());
    words
}

/// The category a name falls in, if any: one of its words is one of the
/// category's, or its plural.
fn interest_of(name: &str) -> Option<&'static str> {
    let words = words_of(name);
    INTEREST.iter().find_map(|(category, keys)| {
        let hit = words.iter().any(|w| {
            keys.iter()
                .any(|k| w == k || w.strip_suffix('s').is_some_and(|stem| stem == *k))
        });
        hit.then_some(*category)
    })
}

/// What a cycle search found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cycles {
    /// Shortest first, then by name.
    pub found: Vec<Cycle>,
    /// The search stopped at a limit: there may be more.
    pub more: bool,
}

/// A value for a variable of type `ty` from a line of text. Text for a
/// String or ID (and for an enum or a scalar of the server's own, which
/// travel as strings); for anything else the line is JSON.
fn value_of(ty: &TypeRef, schema: &Schema, text: &str) -> Result<Value, GraphqlError> {
    let bad = || GraphqlError::BatchValue {
        value: text.chars().take(40).collect(),
        type_text: ty.written(),
    };
    let named = match ty {
        TypeRef::NonNull(inner) => return value_of(inner, schema, text),
        TypeRef::List(_) => None,
        TypeRef::Named(name) => Some(name.as_str()),
    };
    let json = || serde_json::from_str::<Value>(text).map_err(|_| bad());
    match named {
        Some("String" | "ID") => Ok(json!(text)),
        Some("Int") => json().and_then(|v| {
            if v.is_i64() || v.is_u64() {
                Ok(v)
            } else {
                Err(bad())
            }
        }),
        Some("Float") => json().and_then(|v| if v.is_number() { Ok(v) } else { Err(bad()) }),
        Some("Boolean") => json().and_then(|v| if v.is_boolean() { Ok(v) } else { Err(bad()) }),
        Some(name)
            if schema
                .types
                .get(name)
                .is_some_and(|t| t.kind == "INPUT_OBJECT") =>
        {
            json().and_then(|v| if v.is_object() { Ok(v) } else { Err(bad()) })
        }
        Some(_) => Ok(json!(text)),
        None => json().and_then(|v| if v.is_array() { Ok(v) } else { Err(bad()) }),
    }
}

impl Schema {
    /// The query or mutation `name` once for each of `values`, each time
    /// under an alias and with that value for the argument `vary`; at most
    /// `limit` times ([`MAX_ALIASES`] at the very most). The other arguments
    /// are variables all the copies share, with placeholder values. The
    /// selection set is written once, as a fragment.
    pub fn alias_batch(
        &self,
        kind: OperationKind,
        name: &str,
        depth: usize,
        vary: &str,
        values: &[String],
        limit: usize,
    ) -> Result<AliasBatch, GraphqlError> {
        if kind == OperationKind::Subscription {
            return Err(GraphqlError::BatchSubscription);
        }
        let field = self
            .root_fields(kind)
            .iter()
            .find(|f| f.name == name)
            .ok_or_else(|| GraphqlError::NoOperation(name.to_string()))?;
        let varied: &Arg =
            field
                .args
                .iter()
                .find(|a| a.name == vary)
                .ok_or_else(|| GraphqlError::NoArgument {
                    operation: name.to_string(),
                    argument: vary.chars().take(40).collect(),
                })?;
        if values.is_empty() {
            return Err(GraphqlError::BatchEmpty);
        }
        let aliases = values.len().min(limit.clamp(1, MAX_ALIASES));
        let depth = depth.clamp(1, super::MAX_DEPTH);

        let mut declared = Vec::new();
        let mut variables = Map::new();
        let mut budget = super::VALUE_BUDGET;
        for a in field.args.iter().filter(|a| a.name != vary) {
            declared.push(format!("${}: {}", a.name, a.ty.written()));
            let mut stack = Vec::new();
            variables.insert(
                a.name.clone(),
                self.placeholder(&a.ty, &mut stack, &mut budget),
            );
        }
        // The copies' variables are `<argument>_1`, `<argument>_2`, ...; an
        // underscore is added until no other argument's name starts so,
        // or two variables of the document would share a name.
        let mut prefix = format!("{vary}_");
        while field
            .args
            .iter()
            .any(|a| a.name != vary && a.name.starts_with(&prefix))
        {
            prefix.push('_');
        }
        let mut lines = String::new();
        let returned = field.ty.named();
        let composite = self.types.get(returned).is_some_and(TypeDef::composite);
        let fragment = format!("{name}Fields");
        for (i, text) in values.iter().take(aliases).enumerate() {
            let n = i + 1;
            declared.push(format!("${prefix}{n}: {}", varied.ty.written()));
            variables.insert(format!("{prefix}{n}"), value_of(&varied.ty, self, text)?);
            let passed: Vec<String> = field
                .args
                .iter()
                .map(|a| {
                    if a.name == vary {
                        format!("{vary}: ${prefix}{n}")
                    } else {
                        format!("{0}: ${0}", a.name)
                    }
                })
                .collect();
            lines.push_str(&format!("\n  {name}_{n}: {name}({})", passed.join(", ")));
            if composite {
                lines.push_str(&format!(" {{ ...{fragment} }}"));
            }
        }
        let operation = format!("{name}_batch");
        let mut query = format!(
            "{} {operation}({}) {{{lines}\n}}",
            kind.keyword(),
            declared.join(", ")
        );
        if composite {
            let mut budget = FIELD_BUDGET;
            let mut stack = vec![returned.to_string()];
            query.push_str(&format!("\n\nfragment {fragment} on {returned}"));
            // Level 0 with one level of padding taken back: a fragment's
            // set stands at the left margin.
            let mut set = String::new();
            self.select(returned, depth, &mut stack, &mut budget, 0, &mut set);
            query.push_str(&set);
        }
        Ok(AliasBatch {
            built: Built {
                kind,
                name: operation,
                query,
                variables: Value::Object(variables),
            },
            aliases,
            left_out: values.len() - aliases,
        })
    }

    /// The types a field of `def` leads to that hold fields themselves:
    /// (field, type). A union or interface leads to its members.
    fn leads_to<'s>(&'s self, def: &'s TypeDef) -> Vec<(&'s str, &'s str)> {
        let composite = |name: &str| self.types.get(name).is_some_and(TypeDef::composite);
        let mut out: Vec<(&str, &str)> = def
            .fields
            .iter()
            .filter(|f| !f.name.starts_with("__"))
            .map(|f| (f.name.as_str(), f.ty.named()))
            .filter(|(_, to)| composite(to))
            .collect();
        out.extend(
            def.possible
                .iter()
                .filter(|p| composite(p))
                .map(|p| (MEMBER, p.as_str())),
        );
        out
    }

    /// For each type that holds fields, the number of its group: types are
    /// in one group when each can be reached from the other (the strongly
    /// connected components, by Kosaraju's two walks). A cycle stays inside
    /// one group, so a walk never has to leave it.
    fn groups<'s>(&'s self, all: &Ways<'s>) -> HashMap<&'s str, usize> {
        let nodes: Vec<&str> = self
            .types
            .iter()
            .filter(|(name, def)| def.composite() && !name.starts_with("__"))
            .map(|(name, _)| name.as_str())
            .collect();
        let ways = |name: &str| -> Vec<&'s str> {
            all.get(name)
                .map(|ways| ways.iter().map(|(_, to)| *to).collect())
                .unwrap_or_default()
        };
        // First walk: the order in which types are finished.
        let mut seen: HashSet<&str> = HashSet::new();
        let mut finished: Vec<&str> = Vec::with_capacity(nodes.len());
        let mut reversed: HashMap<&str, Vec<&str>> = HashMap::new();
        for &root in &nodes {
            if !seen.insert(root) {
                continue;
            }
            let mut stack: Vec<(&str, Vec<&str>)> = vec![(root, ways(root))];
            while let Some((at, rest)) = stack.last_mut() {
                let at = *at;
                match rest.pop() {
                    Some(to) => {
                        reversed.entry(to).or_default().push(at);
                        if !to.starts_with("__") && seen.insert(to) {
                            stack.push((to, ways(to)));
                        }
                    }
                    None => {
                        finished.push(at);
                        stack.pop();
                    }
                }
            }
        }
        // Second walk, against the fields, from the last finished.
        let mut group: HashMap<&str, usize> = HashMap::new();
        for (number, &root) in finished.iter().rev().enumerate() {
            if group.contains_key(root) {
                continue;
            }
            let mut stack = vec![root];
            group.insert(root, number);
            while let Some(at) = stack.pop() {
                for &from in reversed.get(at).map_or(&[][..], Vec::as_slice) {
                    if !group.contains_key(from) {
                        group.insert(from, number);
                        stack.push(from);
                    }
                }
            }
        }
        group
    }

    /// The cycles of at most `longest` steps, each written from the type
    /// whose name comes first, and whether a walk was cut short.
    fn cycles_within(
        &self,
        ways: &Ways<'_>,
        groups: &HashMap<&str, usize>,
        longest: usize,
        steps: &mut usize,
    ) -> (BTreeSet<(usize, Cycle)>, bool) {
        let mut found: BTreeSet<(usize, Cycle)> = BTreeSet::new();
        let mut cut = false;
        let starts = self
            .types
            .iter()
            .filter(|(name, def)| def.composite() && !name.starts_with("__"));
        for (start, _) in starts {
            let group = groups.get(start.as_str());
            // Through its own group, and through types that come after it:
            // a cycle is found from its first type and from no other.
            let inside = |to: &str| to > start.as_str() && groups.get(to) == group;
            // Depth first, without recursion: the path, and for each type
            // on it how many of its ways on were tried.
            let mut path: Vec<(&str, usize)> = vec![(start.as_str(), 0)];
            let mut taken: Vec<&str> = Vec::new();
            while let Some((at, tried)) = path.last().copied() {
                *steps += 1;
                if *steps > CYCLE_STEPS {
                    return (found, true);
                }
                let Some((field, to)) = ways.get(at).and_then(|w| w.get(tried).copied()) else {
                    path.pop();
                    taken.pop();
                    continue;
                };
                if let Some(last) = path.last_mut() {
                    last.1 += 1;
                }
                if to == start {
                    let chain = path
                        .iter()
                        .zip(taken.iter().chain(std::iter::once(&field)))
                        .map(|((type_name, _), field)| CycleStep {
                            type_name: (*type_name).to_string(),
                            field: (*field).to_string(),
                        })
                        .collect();
                    found.insert((path.len(), Cycle(chain)));
                    if found.len() > MAX_CYCLES {
                        found.pop_last();
                        cut = true;
                    }
                } else if inside(to) && !path.iter().any(|(on, _)| *on == to) {
                    if path.len() < longest {
                        path.push((to, 0));
                        taken.push(field);
                    } else {
                        cut = true;
                    }
                }
            }
        }
        (found, cut)
    }

    /// The types, fields and arguments whose names point at something a
    /// tester looks at first: credentials, tokens, roles, personal data,
    /// files, addresses, debug switches, deletes. Sorted by category, then
    /// by place; [`MAX_POINTS_OF_INTEREST`] at most, and whether there were
    /// more. It reads names only: nothing is sent, and a name proves
    /// nothing about what is behind it.
    pub fn points_of_interest(&self) -> (Vec<PointOfInterest>, bool) {
        let mut found = BTreeSet::new();
        let mut note = |name: &str, place: String| {
            if let Some(category) = interest_of(name) {
                found.insert(PointOfInterest { category, place });
            }
        };
        for (type_name, def) in &self.types {
            if type_name.starts_with("__") {
                continue;
            }
            // A root type's own name says nothing; its fields do.
            let root = [&self.query, &self.mutation, &self.subscription]
                .iter()
                .any(|r| r.as_deref() == Some(type_name.as_str()));
            if !root && matches!(def.kind.as_str(), "OBJECT" | "INPUT_OBJECT" | "INTERFACE") {
                note(type_name, type_name.clone());
            }
            for field in &def.fields {
                note(&field.name, format!("{type_name}.{}", field.name));
                for arg in &field.args {
                    note(
                        &arg.name,
                        format!("{type_name}.{}({})", field.name, arg.name),
                    );
                }
            }
            for input in &def.inputs {
                note(&input.name, format!("{type_name}.{}", input.name));
            }
        }
        let more = found.len() > MAX_POINTS_OF_INTEREST;
        (
            found.into_iter().take(MAX_POINTS_OF_INTEREST).collect(),
            more,
        )
    }

    /// A query that follows `cycle` round and round, `rounds` times: the
    /// request whose answer grows with every round, to see whether the
    /// server limits depth. It starts at the field of the Query type that
    /// reaches the cycle soonest, gives every argument that must be given a
    /// variable with a placeholder value, and ends in `__typename`. The
    /// nesting is [`MAX_CYCLE_DEPTH`] at most. Nothing here sends it.
    pub fn cycle_query(&self, cycle: &Cycle, rounds: usize) -> Result<Built, GraphqlError> {
        let unreachable = || GraphqlError::CycleUnreachable(cycle.to_string());
        let root = self.query.as_deref().ok_or(GraphqlError::NoRoots)?;
        if cycle.0.is_empty() {
            return Err(unreachable());
        }
        let on_cycle = |name: &str| cycle.0.iter().position(|s| s.type_name == name);
        // The shortest way from the Query type to a type of the cycle.
        let mut came_from: HashMap<&str, (&str, &str)> = HashMap::new();
        let mut queue = std::collections::VecDeque::from([root]);
        let mut seen: HashSet<&str> = HashSet::from([root]);
        let mut reached = on_cycle(root).map(|_| root);
        while let (None, Some(at)) = (reached, queue.pop_front()) {
            let Some(def) = self.types.get(at) else {
                continue;
            };
            for (field, to) in self.leads_to(def) {
                if seen.insert(to) {
                    came_from.insert(to, (at, field));
                    queue.push_back(to);
                    if on_cycle(to).is_some() {
                        reached = Some(to);
                        break;
                    }
                }
            }
        }
        let entry = reached.ok_or_else(unreachable)?;
        // (type, field, the type the field leads to), from the root down.
        let mut steps: Vec<(&str, &str, &str)> = Vec::new();
        let mut at = entry;
        while let Some((from, field)) = came_from.get(at) {
            steps.push((from, field, at));
            at = from;
        }
        steps.reverse();
        let lead = steps.len();
        let start = on_cycle(entry).ok_or_else(unreachable)?;
        let len = cycle.0.len();
        let room = MAX_CYCLE_DEPTH.saturating_sub(lead) / len;
        let rounds = rounds.clamp(1, room.max(1));
        for turn in 0..rounds * len {
            let step = &cycle.0[(start + turn) % len];
            let next = &cycle.0[(start + turn + 1) % len];
            steps.push((&step.type_name, &step.field, &next.type_name));
        }
        // One variable for each argument that must be given; a field that
        // comes round again uses the same ones.
        let mut variables = Map::new();
        let mut declared = String::new();
        let mut names: HashMap<(&str, &str, &str), String> = HashMap::new();
        let mut budget = super::VALUE_BUDGET;
        let mut query = String::new();
        let mut closes = 0;
        for (level, (type_name, field, to)) in steps.iter().enumerate() {
            let pad = "  ".repeat(level + 1);
            if *field == MEMBER {
                query.push_str(&format!("\n{pad}... on {to} {{"));
                closes += 1;
                continue;
            }
            let def = (self.types.get(*type_name))
                .and_then(|t| t.fields.iter().find(|f| f.name == *field))
                .ok_or_else(unreachable)?;
            let mut passed = Vec::new();
            for arg in def.args.iter().filter(|a| a.required()) {
                let key = (*type_name, *field, arg.name.as_str());
                if let std::collections::hash_map::Entry::Vacant(slot) = names.entry(key) {
                    let mut name = arg.name.clone();
                    let mut n = 2;
                    while variables.contains_key(&name) {
                        name = format!("{}_{n}", arg.name);
                        n += 1;
                    }
                    let comma = if declared.is_empty() { "" } else { ", " };
                    declared.push_str(&format!("{comma}${name}: {}", arg.ty.written()));
                    let mut stack = Vec::new();
                    variables.insert(
                        name.clone(),
                        self.placeholder(&arg.ty, &mut stack, &mut budget),
                    );
                    slot.insert(name);
                }
                passed.push(format!("{}: ${}", arg.name, names[&key]));
            }
            let args = if passed.is_empty() {
                String::new()
            } else {
                format!("({})", passed.join(", "))
            };
            query.push_str(&format!("\n{pad}{field}{args} {{"));
            closes += 1;
        }
        query.push_str(&format!("\n{}__typename", "  ".repeat(closes + 1)));
        for level in (1..=closes).rev() {
            query.push_str(&format!("\n{}}}", "  ".repeat(level)));
        }
        let name = format!("{}_cycle", cycle.0[start].type_name);
        let head = if declared.is_empty() {
            format!("query {name} {{")
        } else {
            format!("query {name}({declared}) {{")
        };
        Ok(Built {
            kind: OperationKind::Query,
            name,
            query: format!("{head}{query}\n}}"),
            variables: Value::Object(variables),
        })
    }

    /// The cycles among the schema's types, each once: it is written from
    /// the type whose name comes first. The types of the introspection
    /// system (`__Type` and the others) are left out. The shortest are
    /// looked for first, so that a schema with more cycles than are listed
    /// shows its shortest.
    pub fn cycles(&self) -> Cycles {
        let ways: Ways<'_> = (self.types.iter())
            .filter(|(name, def)| def.composite() && !name.starts_with("__"))
            .map(|(name, def)| (name.as_str(), self.leads_to(def)))
            .collect();
        let groups = self.groups(&ways);
        let mut steps = 0usize;
        let mut out = Cycles::default();
        for longest in 1..=MAX_CYCLE_LEN {
            let (found, cut) = self.cycles_within(&ways, &groups, longest, &mut steps);
            let stopped = steps > CYCLE_STEPS;
            // A search that ran out of steps saw less than the one before.
            if !stopped || found.len() >= out.found.len() {
                out.found = found.into_iter().map(|(_, cycle)| cycle).collect();
            }
            out.more = cut || stopped;
            if !cut || stopped || out.found.len() >= MAX_CYCLES {
                break;
            }
        }
        out
    }
}

#[cfg(test)]
mod tests;
