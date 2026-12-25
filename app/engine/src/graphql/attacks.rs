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
