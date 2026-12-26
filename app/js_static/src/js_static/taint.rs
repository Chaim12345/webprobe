//! S-04 stage S2: intraprocedural taint, from a source to a sink.
//!
//! Burp's engine (research §1.4) links AST nodes and symbols with "hops",
//! one small rule per node type, then walks from each source to a sink.
//! This is those rules, including the interprocedural ones of stage S3
//! (argument to parameter, return to call, with matching call sites), but
//! without the execution-order filter: a flow whose statements cannot run
//! in that order is not dropped.
//!
//! Rules implemented, as hops `from -> to`:
//! * assignment `t = v`: `v` -> the target's symbol (an identifier's
//!   binding; the **property name** of a member chain's last segment,
//!   since properties are tracked by name, not by object; the base of an
//!   index expression), and `v` -> the assignment expression;
//! * declaration `var x = v`: `v` -> `x`;
//! * identifier read: its symbol -> the identifier;
//! * member read `a.b`: the property name `b` -> the expression (the
//!   object's taint does not pass to its members);
//! * index read `a[i]`: `a` -> the expression;
//! * `+`, `||`, `&&`: both operands -> the expression; no other operator;
//! * comma: the last operand; parentheses: the inner expression; `?:`:
//!   both branches;
//! * a preserver call: the declared argument, or the receiver, -> the call;
//! * a call of a function the program defines (a declaration, or a
//!   variable holding a function or arrow expression): argument *n* -> the
//!   function's parameter *n*, and what the function returns -> the call.
//!   A path that enters a function through one call may only return to
//!   that same call.
//!
//! Beyond Burp's grammar: a template literal's expressions -> the literal,
//! and `??` like `||`. Burp cannot parse either.
//!
//! Also beyond Burp: a variable that an anchored test for word characters
//! and hyphens let through (`if (/^[a-z]+$/.test(x)) { … }`) carries no
//! taint in that branch, since no such value does harm in any sink.
//!
//! Beyond Burp's tables, which are older than the API and do not name it:
//! the URL parser objects. The first argument of `new URLSearchParams(x)`
//! and `new URL(x)` -> the object, a URL object -> its `searchParams`, and
//! the object -> what `.get()` and `.getAll()` return, as a `true`
//! preserver (they return one decoded part, as `decodeURIComponent` does).

use super::Deadline;
use super::marks::{Mark, marks_in};
use super::order::{Place, Places};
use super::tables::{Context, Declaration, Role};
use oxc_allocator::Allocator;
use oxc_ast::ast::{
    ArrowFunctionBody, ArrowFunctionExpression, AssignmentExpression, AssignmentTarget,
    BinaryExpression, BindingPattern, CallExpression, ComputedMemberExpression,
    ConditionalExpression, Expression, FormalParameters, Function, IdentifierReference,
    IfStatement, LogicalExpression, NewExpression, ParenthesizedExpression, RegExpFlags,
    ReturnStatement, SequenceExpression, StaticMemberExpression, TemplateLiteral,
    VariableDeclarator,
};
use oxc_ast_visit::{Visit, walk};
use oxc_parser::Parser;
use oxc_semantic::{Scoping, SemanticBuilder, SymbolId};
use oxc_span::{GetSpan, SourceType, Span};
use oxc_syntax::operator::{BinaryOperator, LogicalOperator};
use oxc_syntax::scope::ScopeFlags;
use std::collections::{HashMap, HashSet};

/// What taint rests on.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Node {
    /// An expression, by its place in the program.
    Expr(u32, u32),
    /// A binding the program declares.
    Symbol(SymbolId),
    /// A name nothing in the program declares.
    Global(String),
    /// A property name, whatever object it is on.
    Property(String),
    /// What a function returns, by where the function starts.
    Return(u32),
}

/// How a hop relates to a function call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Via {
    Plain,
    /// Into a function, through the call at this offset.
    Call(u32),
    /// Out of a function, back to the call at this offset.
    Return(u32),
}

#[derive(Clone, Debug)]
struct Hop {
    to: Node,
    /// Through a `true` preserver (research §1.5).
    strong: bool,
    via: Via,
}

/// A function the program defines and binds to a name.
#[derive(Clone, Debug)]
struct Defined {
    /// Where the function starts: its identity.
    id: u32,
    params: Vec<Option<SymbolId>>,
}

fn parameters(params: &FormalParameters) -> Vec<Option<SymbolId>> {
    params
        .items
        .iter()
        .map(|p| match &p.pattern {
            BindingPattern::BindingIdentifier(id) => id.symbol_id.get(),
            _ => None,
        })
        .collect()
}

/// The functions bound to a symbol: declarations, and variables
/// initialised with a function or arrow expression.
#[derive(Default)]
struct Definitions(HashMap<SymbolId, Defined>);

impl<'a> Visit<'a> for Definitions {
    fn visit_function(&mut self, it: &Function<'a>, flags: ScopeFlags) {
        if let Some(symbol) = it.id.as_ref().and_then(|id| id.symbol_id.get()) {
            self.0.insert(
                symbol,
                Defined {
                    id: it.span.start,
                    params: parameters(&it.params),
                },
            );
        }
        walk::walk_function(self, it, flags);
    }

    fn visit_variable_declarator(&mut self, it: &VariableDeclarator<'a>) {
        if let BindingPattern::BindingIdentifier(id) = &it.id
            && let Some(symbol) = id.symbol_id.get()
        {
            let defined = match &it.init {
                Some(Expression::FunctionExpression(f)) => Some(Defined {
                    id: f.span.start,
                    params: parameters(&f.params),
                }),
                Some(Expression::ArrowFunctionExpression(f)) => Some(Defined {
                    id: f.span.start,
                    params: parameters(&f.params),
                }),
                _ => None,
            };
            if let Some(defined) = defined {
                self.0.insert(symbol, defined);
            }
        }
        walk::walk_variable_declarator(self, it);
    }
}

fn expr(span: Span) -> Node {
    Node::Expr(span.start, span.end)
}

/// A flow from a source to a sink.
#[derive(Clone, Debug)]
pub struct Finding {
    pub source: &'static Declaration,
    pub sink: &'static Declaration,
    /// The source read and the sink value, as offsets into the program.
    pub source_at: (usize, usize),
    pub sink_at: (usize, usize),
    /// The expressions the value passed through, source first.
    pub path: Vec<(usize, usize)>,
}

/// Whether `pattern` matches nothing but whole values of ASCII letters,
/// digits, `_` and `-`. Only a plain sequence of characters and classes with
/// quantifiers is read; anything else is "no".
fn words_only(pattern: &str) -> bool {
    let Some(inner) = pattern.strip_prefix('^').and_then(|p| p.strip_suffix('$')) else {
        return false;
    };
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_' || c == b'-';
    let mut rest = inner.as_bytes();
    while let Some((&first, after)) = rest.split_first() {
        rest = match first {
            b'\\' if matches!(after.first(), Some(b'w' | b'd')) => &after[1..],
            b'[' => {
                let Some(end) = after.iter().position(|c| *c == b']') else {
                    return false;
                };
                if !class_is_words(&after[..end], word) {
                    return false;
                }
                &after[end + 1..]
            }
            c if word(c) => after,
            _ => return false,
        };
        rest = match rest.first() {
            Some(b'+' | b'*' | b'?') => &rest[1..],
            Some(b'{') => match rest.iter().position(|c| *c == b'}') {
                Some(end)
                    if rest[1..end]
                        .iter()
                        .all(|c| c.is_ascii_digit() || *c == b',') =>
                {
                    &rest[end + 1..]
                }
                _ => return false,
            },
            _ => rest,
        };
    }
    true
}

/// The same for what stands between the brackets of a class. A range counts
/// when both ends are of one kind: `A-z` also holds `[`, `0-z` also `<`.
fn class_is_words(mut class: &[u8], word: impl Fn(u8) -> bool) -> bool {
    loop {
        class = match class {
            [] => return true,
            [b'\\', b'w' | b'd', rest @ ..] => rest,
            [from, b'-', to, rest @ ..] => {
                let kinds = [
                    u8::is_ascii_lowercase,
                    u8::is_ascii_uppercase,
                    u8::is_ascii_digit,
                ];
                if !kinds.iter().any(|of| of(from) && of(to)) {
                    return false;
                }
                rest
            }
            [c, rest @ ..] if word(*c) => rest,
            _ => return false,
        };
    }
}

struct Builder<'s, 'a> {
    scoping: &'s Scoping,
    source: &'a str,
    hops: HashMap<Node, Vec<Hop>>,
    defined: HashMap<SymbolId, Defined>,
    /// The functions being walked, innermost last.
    inside: Vec<u32>,
    /// The variables a test let through for the branch being walked.
    checked: Vec<SymbolId>,
}

impl Builder<'_, '_> {
    /// `strong`: through a `true` preserver (research §1.5).
    fn hop(&mut self, from: Node, to: Node, strong: bool) {
        self.hop_via(from, to, strong, Via::Plain);
    }

    fn hop_via(&mut self, from: Node, to: Node, strong: bool, via: Via) {
        if from != to {
            self.hops
                .entry(from)
                .or_default()
                .push(Hop { to, strong, via });
        }
    }

    fn symbol_of(&self, identifier: &IdentifierReference) -> Node {
        identifier
            .reference_id
            .get()
            .and_then(|id| self.scoping.get_reference(id).symbol_id())
            .map_or_else(|| Node::Global(identifier.name.to_string()), Node::Symbol)
    }

    /// The variables that hold only word characters when `test` is true
    /// (see [`words_only`]). One that is assigned again may hold something
    /// else by the time it is read, so it does not count.
    fn checked_by(&self, test: &Expression, out: &mut Vec<SymbolId>) {
        match test {
            Expression::ParenthesizedExpression(inner) => self.checked_by(&inner.expression, out),
            Expression::LogicalExpression(both) if both.operator == LogicalOperator::And => {
                self.checked_by(&both.left, out);
                self.checked_by(&both.right, out);
            }
            Expression::CallExpression(call) => {
                if let Expression::StaticMemberExpression(callee) = &call.callee
                    && callee.property.name == "test"
                    && let Expression::RegExpLiteral(literal) = &callee.object
                    && !literal.regex.flags.contains(RegExpFlags::M)
                    && words_only(literal.regex.pattern.text.as_str())
                    && let Some(Expression::Identifier(value)) =
                        call.arguments.first().and_then(|a| a.as_expression())
                    && let Node::Symbol(symbol) = self.symbol_of(value)
                    && !self.scoping.symbol_is_mutated(symbol)
                    && self.scoping.symbol_redeclarations(symbol).is_empty()
                {
                    out.push(symbol);
                }
            }
            _ => {}
        }
    }

    /// The symbol an assignment to `target` taints.
    fn target(&self, target: &AssignmentTarget) -> Option<Node> {
        match target {
            AssignmentTarget::AssignmentTargetIdentifier(identifier) => {
                Some(self.symbol_of(identifier))
            }
            AssignmentTarget::StaticMemberExpression(member) => {
                Some(Node::Property(member.property.name.to_string()))
            }
            AssignmentTarget::ComputedMemberExpression(member) => match &member.object {
                Expression::Identifier(base) => Some(self.symbol_of(base)),
                other => Some(expr(other.span())),
            },
            _ => None,
        }
    }

    fn text(&self, span: Span) -> &str {
        self.source
            .get(span.start as usize..span.end as usize)
            .unwrap_or_default()
    }
}

impl<'a> Visit<'a> for Builder<'_, 'a> {
    fn visit_assignment_expression(&mut self, it: &AssignmentExpression<'a>) {
        let value = expr(it.right.span());
        if let Some(target) = self.target(&it.left) {
            self.hop(value.clone(), target, false);
        }
        self.hop(value, expr(it.span), false);
        walk::walk_assignment_expression(self, it);
    }

    fn visit_variable_declarator(&mut self, it: &VariableDeclarator<'a>) {
        if let (BindingPattern::BindingIdentifier(id), Some(init)) = (&it.id, &it.init)
            && let Some(symbol) = id.symbol_id.get()
        {
            self.hop(expr(init.span()), Node::Symbol(symbol), false);
        }
        walk::walk_variable_declarator(self, it);
    }

    fn visit_identifier_reference(&mut self, it: &IdentifierReference<'a>) {
        let symbol = self.symbol_of(it);
        if matches!(&symbol, Node::Symbol(s) if self.checked.contains(s)) {
            return;
        }
        self.hop(symbol, expr(it.span), false);
    }

    fn visit_if_statement(&mut self, it: &IfStatement<'a>) {
        self.visit_expression(&it.test);
        let before = self.checked.len();
        let mut checked = Vec::new();
        self.checked_by(&it.test, &mut checked);
        self.checked.extend(checked);
        self.visit_statement(&it.consequent);
        self.checked.truncate(before);
        if let Some(alternate) = &it.alternate {
            self.visit_statement(alternate);
        }
    }

    fn visit_static_member_expression(&mut self, it: &StaticMemberExpression<'a>) {
        self.hop(
            Node::Property(it.property.name.to_string()),
            expr(it.span),
            false,
        );
        if it.property.name == "searchParams" {
            self.hop(expr(it.object.span()), expr(it.span), false);
        }
        walk::walk_static_member_expression(self, it);
    }

    fn visit_computed_member_expression(&mut self, it: &ComputedMemberExpression<'a>) {
        self.hop(expr(it.object.span()), expr(it.span), false);
        walk::walk_computed_member_expression(self, it);
    }

    fn visit_binary_expression(&mut self, it: &BinaryExpression<'a>) {
        if it.operator == BinaryOperator::Addition {
            self.hop(expr(it.left.span()), expr(it.span), false);
            self.hop(expr(it.right.span()), expr(it.span), false);
        }
        walk::walk_binary_expression(self, it);
    }

    fn visit_logical_expression(&mut self, it: &LogicalExpression<'a>) {
        self.hop(expr(it.left.span()), expr(it.span), false);
        self.hop(expr(it.right.span()), expr(it.span), false);
        walk::walk_logical_expression(self, it);
    }

    fn visit_sequence_expression(&mut self, it: &SequenceExpression<'a>) {
        if let Some(last) = it.expressions.last() {
            self.hop(expr(last.span()), expr(it.span), false);
        }
        walk::walk_sequence_expression(self, it);
    }

    fn visit_parenthesized_expression(&mut self, it: &ParenthesizedExpression<'a>) {
        self.hop(expr(it.expression.span()), expr(it.span), false);
        walk::walk_parenthesized_expression(self, it);
    }

    fn visit_conditional_expression(&mut self, it: &ConditionalExpression<'a>) {
        self.hop(expr(it.consequent.span()), expr(it.span), false);
        self.hop(expr(it.alternate.span()), expr(it.span), false);
        self.visit_expression(&it.test);
        let before = self.checked.len();
        let mut checked = Vec::new();
        self.checked_by(&it.test, &mut checked);
        self.checked.extend(checked);
        self.visit_expression(&it.consequent);
        self.checked.truncate(before);
        self.visit_expression(&it.alternate);
    }

    fn visit_template_literal(&mut self, it: &TemplateLiteral<'a>) {
        for part in &it.expressions {
            self.hop(expr(part.span()), expr(it.span), false);
        }
        walk::walk_template_literal(self, it);
    }

    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        let name = self.text(it.callee.span()).to_string();
        let preservers = super::tables::declarations()
            .iter()
            .filter(|d| d.role == Role::Preserver && d.matches(&name));
        for preserver in preservers {
            let strong = preserver.flag == 1;
            let from = match preserver.arg {
                Some(-1) => match &it.callee {
                    Expression::StaticMemberExpression(member) => Some(member.object.span()),
                    _ => None,
                },
                Some(n) => usize::try_from(n)
                    .ok()
                    .and_then(|n| it.arguments.get(n))
                    .map(GetSpan::span),
                None => None,
            };
            if let Some(from) = from {
                self.hop(expr(from), expr(it.span), strong);
            }
        }
        // One parameter's value, out of a query parser object.
        if let Expression::StaticMemberExpression(member) = &it.callee
            && matches!(member.property.name.as_str(), "get" | "getAll")
        {
            self.hop(expr(member.object.span()), expr(it.span), true);
        }
        // A call of a function the program defines.
        let defined = match &it.callee {
            Expression::Identifier(callee) => match self.symbol_of(callee) {
                Node::Symbol(symbol) => self.defined.get(&symbol).cloned(),
                _ => None,
            },
            _ => None,
        };
        if let Some(defined) = defined {
            let site = it.span.start;
            for (argument, parameter) in it.arguments.iter().zip(&defined.params) {
                if let Some(parameter) = parameter {
                    self.hop_via(
                        expr(argument.span()),
                        Node::Symbol(*parameter),
                        false,
                        Via::Call(site),
                    );
                }
            }
            self.hop_via(
                Node::Return(defined.id),
                expr(it.span),
                false,
                Via::Return(site),
            );
        }
        walk::walk_call_expression(self, it);
    }

    fn visit_new_expression(&mut self, it: &NewExpression<'a>) {
        let name = self.text(it.callee.span());
        let name = name.strip_prefix("window.").unwrap_or(name);
        if matches!(name, "URLSearchParams" | "URL")
            && let Some(query) = it.arguments.first()
        {
            self.hop(expr(query.span()), expr(it.span), false);
        }
        walk::walk_new_expression(self, it);
    }

    fn visit_function(&mut self, it: &Function<'a>, flags: ScopeFlags) {
        self.inside.push(it.span.start);
        walk::walk_function(self, it, flags);
        self.inside.pop();
    }

    fn visit_arrow_function_expression(&mut self, it: &ArrowFunctionExpression<'a>) {
        self.inside.push(it.span.start);
        // `x => expr` returns the expression.
        if !matches!(it.body, ArrowFunctionBody::FunctionBody(_)) {
            self.hop(expr(it.body.span()), Node::Return(it.span.start), false);
        }
        walk::walk_arrow_function_expression(self, it);
        self.inside.pop();
    }

    fn visit_return_statement(&mut self, it: &ReturnStatement<'a>) {
        if let (Some(value), Some(function)) = (&it.argument, self.inside.last().copied()) {
            self.hop(expr(value.span()), Node::Return(function), false);
        }
        walk::walk_return_statement(self, it);
    }
}

/// Most hops one path may have, and most steps one program's search may
/// take: guards on pathological code beside the caller's [`Deadline`].
const MAX_PATH: usize = 200;
const MAX_STEPS: usize = 2_000_000;

/// String literals (and identifiers) of the program that equal `payload`.
struct Literals<'p> {
    payload: &'p str,
    found: Vec<Mark>,
}

impl<'a> Visit<'a> for Literals<'_> {
    fn visit_string_literal(&mut self, it: &oxc_ast::ast::StringLiteral<'a>) {
        if it.value.as_str() == self.payload {
            self.push(it.span);
        }
    }

    fn visit_identifier_reference(&mut self, it: &IdentifierReference<'a>) {
        if it.name.as_str() == self.payload {
            self.push(it.span);
        }
    }
}

impl Literals<'_> {
    fn push(&mut self, span: Span) {
        self.found.push(Mark {
            declaration: super::tables::literal_source(),
            start: span.start as usize,
            end: span.end as usize,
        });
    }
}

/// Every source-to-sink flow in `program_source`, one per pair of source
/// read and sink value, in source order of the sink.
pub fn findings(program_source: &str) -> Vec<Finding> {
    search(program_source, None, Deadline::none(), &[])
}

/// [`findings`] that stops at `deadline` and returns what it had found.
/// `unordered` are the parts of the program whose top level does not run
/// in document order ([`super::Program::unordered`]).
pub fn findings_until(
    program_source: &str,
    deadline: Deadline,
    unordered: &[(usize, usize)],
) -> Vec<Finding> {
    search(program_source, None, deadline, unordered)
}

/// The flows of a reflected or stored analysis (research §3): the only
/// source is a string literal, or an identifier, of the program equal to
/// `payload`, the value the scanner submitted. None of the built-in
/// sources is used.
pub fn findings_from_literal(program_source: &str, payload: &str) -> Vec<Finding> {
    if payload.is_empty() {
        return Vec::new();
    }
    search(program_source, Some(payload), Deadline::none(), &[])
}

/// [`findings_from_literal`] that stops at `deadline`.
pub fn findings_from_literal_until(
    program_source: &str,
    payload: &str,
    deadline: Deadline,
    unordered: &[(usize, usize)],
) -> Vec<Finding> {
    if payload.is_empty() {
        return Vec::new();
    }
    search(program_source, Some(payload), deadline, unordered)
}

/// Where the value on a path was last evaluated, for the execution-order
/// filter (see [`super::order`]).
#[derive(Clone, Copy, Default)]
struct Reached {
    /// The latest top-level statement.
    top: Option<u32>,
    /// The latest statement of a function, while the value has since
    /// rested only on that function's own variables.
    local: Option<Place>,
}

impl Reached {
    /// The state after the value moves on to `node`, or `None` when that
    /// step would run before the place the value came from.
    fn step(mut self, node: &Node, places: &Places, scoping: &Scoping) -> Option<Reached> {
        match node {
            Node::Expr(at, _) => match places.of(*at) {
                Some(place) if place.top_level() => {
                    if self.top.is_some_and(|last| place.statement < last) {
                        return None;
                    }
                    self.top = Some(place.statement);
                    self.local = None;
                }
                Some(place) => {
                    if self.local.is_some_and(|last| {
                        last.region == place.region && place.statement < last.statement
                    }) {
                        return None;
                    }
                    self.local = Some(place);
                }
                None => self.local = None,
            },
            Node::Symbol(symbol) => {
                if self
                    .local
                    .is_some_and(|last| places.region_of_symbol(scoping, *symbol) != last.region)
                {
                    self.local = None;
                }
            }
            Node::Global(_) | Node::Property(_) | Node::Return(_) => self.local = None,
        }
        Some(self)
    }
}

fn search(
    program_source: &str,
    literal: Option<&str>,
    deadline: Deadline,
    unordered: &[(usize, usize)],
) -> Vec<Finding> {
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, program_source, SourceType::cjs()).parse();
    if parsed.panicked || deadline.passed() {
        return Vec::new();
    }
    let mut all: Vec<Mark> = marks_in(program_source, &parsed.program);
    if let Some(payload) = literal {
        all.retain(|m| m.declaration.role != Role::Source);
        let mut literals = Literals {
            payload,
            found: Vec::new(),
        };
        literals.visit_program(&parsed.program);
        all.extend(literals.found);
    }
    let semantic = SemanticBuilder::new().build(&parsed.program).semantic;
    let mut definitions = Definitions::default();
    definitions.visit_program(&parsed.program);
    let mut builder = Builder {
        scoping: semantic.scoping(),
        source: program_source,
        hops: HashMap::new(),
        defined: definitions.0,
        inside: Vec::new(),
        checked: Vec::new(),
    };
    builder.visit_program(&parsed.program);
    let hops = builder.hops;
    let places = Places::of_program(&parsed.program, unordered);
    let scoping = semantic.scoping();
    if deadline.passed() {
        return Vec::new();
    }

    let key = |m: &Mark| Node::Expr(m.start as u32, m.end as u32);
    let mut sinks: HashMap<Node, Vec<&Mark>> = HashMap::new();
    for mark in all.iter().filter(|m| m.declaration.role == Role::Sink) {
        sinks.entry(key(mark)).or_default().push(mark);
    }
    let mut out: Vec<Finding> = Vec::new();
    let mut steps = 0usize;
    for source in all.iter().filter(|m| m.declaration.role == Role::Source) {
        // Depth-first from the source read; `strong` records whether the
        // path so far passed a `true` preserver.
        let start = key(source);
        // Each frame: the node, the next hop to try, whether a `true`
        // preserver was passed, the calls entered and not yet left, and
        // where the value was last evaluated.
        let Some(reached) = Reached::default().step(&start, &places, scoping) else {
            continue;
        };
        let mut stack: Vec<(Node, usize, bool, Vec<u32>, Reached)> =
            vec![(start.clone(), 0, false, Vec::new(), reached)];
        let mut path: Vec<Node> = vec![start.clone()];
        let mut on_path: HashSet<Node> = HashSet::from([start]);
        let mut reported: HashSet<(Node, bool)> = HashSet::new();
        while let Some((node, next, strong, calls, reached)) = stack.last().cloned() {
            steps += 1;
            if steps > MAX_STEPS || (steps % Deadline::EVERY == 1 && deadline.passed()) {
                return out;
            }
            if next == 0
                && let Some(found) = sinks.get(&node)
                && reported.insert((node.clone(), strong))
            {
                for sink in found {
                    let (s, k) = (source.declaration, sink.declaration);
                    // Same context on both ends (URL to URL, cookie to
                    // cookie) is not an issue unless a `true` preserver
                    // changed the value on the way (research §1.5).
                    if s.context != Context::None && s.context == k.context && !strong {
                        continue;
                    }
                    let duplicate = out.iter().any(|f| {
                        f.source_at == (source.start, source.end)
                            && f.sink_at == (sink.start, sink.end)
                            && std::ptr::eq(f.sink, k)
                            && std::ptr::eq(f.source, s)
                    });
                    if !duplicate {
                        out.push(Finding {
                            source: s,
                            sink: k,
                            source_at: (source.start, source.end),
                            sink_at: (sink.start, sink.end),
                            path: path
                                .iter()
                                .filter_map(|n| match n {
                                    Node::Expr(a, b) => Some((*a as usize, *b as usize)),
                                    _ => None,
                                })
                                .collect(),
                        });
                    }
                }
            }
            let step = hops.get(&node).and_then(|edges| edges.get(next)).cloned();
            match step {
                Some(hop) => {
                    if let Some(top) = stack.last_mut() {
                        top.1 += 1;
                    }
                    // Calls and returns must match (research §1.4): a
                    // path that entered a function through one call may
                    // not leave it into another. A path that began inside
                    // the function may return to any caller.
                    let mut calls = calls;
                    let allowed = match hop.via {
                        Via::Plain => true,
                        Via::Call(site) => {
                            calls.push(site);
                            true
                        }
                        Via::Return(site) => match calls.last() {
                            Some(entered) if *entered == site => {
                                calls.pop();
                                true
                            }
                            Some(_) => false,
                            None => true,
                        },
                    };
                    // Through a page global the call context is lost.
                    if matches!(hop.to, Node::Global(_)) {
                        calls.clear();
                    }
                    // A step that ran before the one the value came
                    // from is not a flow (the execution-order filter).
                    let reached = reached.step(&hop.to, &places, scoping);
                    if allowed
                        && path.len() < MAX_PATH
                        && let Some(reached) = reached
                        && on_path.insert(hop.to.clone())
                    {
                        path.push(hop.to.clone());
                        stack.push((hop.to, 0, strong || hop.strong, calls, reached));
                    }
                }
                None => {
                    stack.pop();
                    if let Some(done) = path.pop() {
                        on_path.remove(&done);
                    }
                }
            }
        }
    }
    out.sort_by_key(|f| (f.sink_at, f.source_at));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// (source display, sink display) of each flow in `code`.
    fn flows(code: &str) -> Vec<(String, String)> {
        findings(code)
            .into_iter()
            .map(|f| (f.source.display.clone(), f.sink.display.clone()))
            .collect()
    }

    fn one(code: &str) -> (String, String) {
        let found = flows(code);
        assert_eq!(found.len(), 1, "{code}: {found:?}");
        found.into_iter().next().unwrap()
    }

    #[test]
    fn a_source_written_straight_into_a_sink_is_a_flow() {
        assert_eq!(
            one("document.write(location.hash);"),
            ("location.hash".into(), "document.write()".into())
        );
        assert_eq!(
            one("el.innerHTML = document.referrer;").1,
            "the 'innerHTML' property of a DOM element"
        );
        assert_eq!(one("eval(window.name);").0, "window.name");
    }

    #[test]
    fn taint_follows_variables_concatenation_and_the_listed_operators() {
        assert_eq!(
            one("var h = location.hash; var msg = 'Hi ' + h; el.innerHTML = msg;").0,
            "location.hash"
        );
        assert_eq!(
            one("var a; a = location.hash; document.write(a);").0,
            "location.hash"
        );
        assert_eq!(
            one("var v = location.hash || 'x'; document.write(v);").0,
            "location.hash"
        );
        assert_eq!(
            one("var v = ok ? location.hash : ''; document.write(v);").0,
            "location.hash"
        );
        assert_eq!(
            one("var v = (0, location.hash); document.write((v));").0,
            "location.hash"
        );
        // An index read takes the taint of its base.
        assert_eq!(
            one("var v = location.hash; document.write(v[0]);").0,
            "location.hash"
        );
        // No rule carries an element into an array literal.
        assert!(flows("var v = [location.hash]; document.write(v[0]);").is_empty());
    }

    #[test]
    fn operators_burp_does_not_follow_stop_the_taint() {
        assert!(flows("var n = location.hash - 1; document.write(n);").is_empty());
        assert!(flows("var b = location.hash == 'a'; document.write(b);").is_empty());
        assert!(flows("var t = typeof location.hash; document.write(t);").is_empty());
        // Nor does a call that is not a preserver.
        assert!(flows("var s = clean(location.hash); document.write(s);").is_empty());
        // Untainted data is not a flow.
        assert!(flows("var s = 'static'; document.write(s);").is_empty());
    }

    #[test]
    fn a_value_a_word_test_let_through_carries_no_taint() {
        let safe = [
            "if (/^[a-z]+$/.test(v)) { document.write(v); }",
            "if (v && (/^[A-Za-z0-9_-]{1,20}$/i.test(v))) document.write('<b>' + v);",
            "document.write(/^\\w+-\\d*$/.test(v) ? v : 'none');",
        ];
        for code in safe {
            let code = format!("var v = location.hash; {code}");
            assert!(flows(&code).is_empty(), "{code}");
        }
        let unsafe_ = [
            // The other branch, and after the statement.
            "if (/^[a-z]+$/.test(v)) {} else { document.write(v); }",
            "if (/^[a-z]+$/.test(v)) {} document.write(v);",
            // Either side may have been true.
            "if (/^[a-z]+$/.test(v) || w) { document.write(v); }",
            // Not anchored to the whole value.
            "if (/[a-z]+/.test(v)) { document.write(v); }",
            "if (/^[a-z]+$/m.test(v)) { document.write(v); }",
            // Wider than it looks: A-z holds "[", 0-z holds "<".
            "if (/^[A-z]+$/.test(v)) { document.write(v); }",
            "if (/^[0-z]+$/.test(v)) { document.write(v); }",
            "if (/^[^a-z]+$/.test(v)) { document.write(v); }",
            "if (/^a|b$/.test(v)) { document.write(v); }",
            "if (/^.+$/.test(v)) { document.write(v); }",
            // Assigned again after the test.
            "if (/^[a-z]+$/.test(v)) { v = location.search; document.write(v); }",
        ];
        for code in unsafe_ {
            let code = format!("var v = location.hash; {code}");
            assert!(!flows(&code).is_empty(), "{code}");
        }
        // "//16843009/" passes this one and is another host.
        let path = "var v = decodeURIComponent(location.hash);
             if (/^\\/[a-z0-9\\/]*$/.test(v)) { location.assign(v); }";
        assert!(!flows(path).is_empty());
    }

    #[test]
    fn preservers_pass_taint_from_an_argument_or_the_receiver() {
        assert_eq!(
            one("var q = decodeURIComponent(location.hash); document.write(q);").0,
            "location.hash"
        );
        assert_eq!(
            one("var q = location.hash.substring(1); document.write(q);").0,
            "location.hash"
        );
        assert_eq!(
            one("el.innerHTML = unescape(document.referrer).toLowerCase();").0,
            "document.referrer"
        );
    }

    #[test]
    fn properties_are_tracked_by_name_across_objects() {
        // Burp's model: `o.x = t` taints every read of a property `x`.
        assert_eq!(
            one("cfg.zzz = location.hash; document.write(other.zzz);").0,
            "location.hash"
        );
        // The object's own taint does not pass to its other members.
        assert!(flows("var o = location.hash; document.write(o.length);").is_empty());
    }

    #[test]
    fn the_same_context_on_both_ends_needs_a_true_preserver() {
        // URL to URL: not an issue as it is ...
        assert!(flows("location = location.pathname;").is_empty());
        // ... but it is once the value went through a `true` preserver.
        assert_eq!(
            one("location = location.pathname.substring(1);"),
            ("location.pathname".into(), "location".into())
        );
        // A source without a context is always reportable.
        assert_eq!(one("location = location.hash;").0, "location.hash");
    }

    #[test]
    fn a_step_that_ran_before_its_value_existed_is_not_a_flow() {
        let none = |code: &str| assert!(flows(code).is_empty(), "{code}: {:?}", flows(code));
        let some = |code: &str| assert_eq!(flows(code).len(), 1, "{code}: {:?}", flows(code));
        // Top level: statements run once, in order.
        some("var x = location.hash; document.write(x);");
        none("var x; document.write(x); x = location.hash;");
        none("function id(v) { return v; } var y; document.write(y); y = id(location.hash);");
        none("var o = {}; document.write(o.p); o.p = location.hash;");
        // Code that repeats is one place.
        some("var x; for (;;) { document.write(x); x = location.hash; }");
        // A function may be called at any time.
        some("var x; function f() { document.write(x); } x = location.hash; f();");
        some("var x; function f() { document.write(x); x = location.hash; } f(); f();");
        some("var x; setTimeout(function () { document.write(x); }); x = location.hash;");
        some("var x; class K { constructor() { document.write(x); } } x = location.hash; new K();");
        // Inside a function: its own variables live for one call.
        some("function f() { var y = location.hash; document.write(y); }");
        none("function f() { var y; document.write(y); y = location.hash; }");
        none("var f = (a) => { let y; document.write(y); y = location.hash; };");
        some("function f() { var y; while (a) { document.write(y); y = location.hash; } }");
        some(
            "function f() { var y; setTimeout(function () { document.write(y); }); y = location.hash; }",
        );
        some("function f() { var y; function g() { document.write(y); } y = location.hash; g(); }");
        // A value kept outside the function outlives the call.
        some("var o = {}; function f() { document.write(o.p); o.p = location.hash; }");
        // Parts of a page with no place in document order are not judged.
        let code = "document.write(x);\n;\nx = location.hash;";
        assert!(findings_until(code, Deadline::none(), &[]).is_empty());
        assert_eq!(findings_until(code, Deadline::none(), &[(0, 18)]).len(), 1);
        assert_eq!(findings_until(code, Deadline::none(), &[(22, 39)]).len(), 1);
    }

    #[test]
    fn flows_cross_script_blocks_through_globals() {
        let units = [
            "var token = location.hash;",
            "function show() { document.getElementById('o').innerHTML = token; }",
        ];
        assert_eq!(one(&units.join("\n;\n")).0, "location.hash");
    }

    #[test]
    fn flows_pass_through_functions_the_program_defines() {
        // Argument to parameter.
        assert_eq!(
            one("function w(x) { document.write(x); } w(location.hash);").0,
            "location.hash"
        );
        // Return to call.
        assert_eq!(
            one("function g() { return location.hash; } document.write(g());").0,
            "location.hash"
        );
        // In and out again, with a second parameter that is not tainted.
        assert_eq!(
            one("function wrap(tag, v) { return '<' + tag + '>' + v; }\n\
                 el.innerHTML = wrap('b', location.hash);")
            .0,
            "location.hash"
        );
        // Function and arrow expressions held in variables, hoisting.
        assert_eq!(
            one("show(location.hash); var show = function (m) { el.innerHTML = m; };").0,
            "location.hash"
        );
        assert_eq!(
            one("const id = (v) => v; document.write(id(document.referrer));").0,
            "document.referrer"
        );
        assert_eq!(
            one("const get = () => { return window.name; }; eval(get());").0,
            "window.name"
        );
        // The untainted argument does not make a flow.
        assert!(flows("function w(a, b) { document.write(a); } w('x', location.hash);").is_empty());
        // A function that is not defined here is not followed.
        assert!(flows("document.write(lib.clean(location.hash));").is_empty());
    }

    #[test]
    fn a_path_returns_only_to_the_call_it_entered_through() {
        // `id` is called twice: the taint entering through the first call
        // must not come out of the second.
        let code = "function id(v) { return v; }\n\
                    var a = id(location.hash);\n\
                    var b = id('safe');\n\
                    document.write(b);";
        assert!(flows(code).is_empty(), "{:?}", flows(code));
        let code = "function id(v) { return v; }\n\
                    var a = id(location.hash);\n\
                    var b = id('safe');\n\
                    document.write(a);";
        assert_eq!(one(code).0, "location.hash");
        // Recursion terminates.
        assert_eq!(
            one("function r(v, n) { return n ? r(v, n - 1) : v; } document.write(r(location.hash, 3));").0,
            "location.hash"
        );
    }

    #[test]
    fn a_finding_carries_the_places_and_the_path() {
        let code = "var h = location.hash;\ndocument.write('<p>' + h);";
        let found = findings(code);
        assert_eq!(found.len(), 1);
        let f = &found[0];
        assert_eq!(&code[f.source_at.0..f.source_at.1], "location.hash");
        assert_eq!(&code[f.sink_at.0..f.sink_at.1], "'<p>' + h");
        let path: Vec<&str> = f.path.iter().map(|(a, b)| &code[*a..*b]).collect();
        assert_eq!(path, ["location.hash", "h", "'<p>' + h"]);
        assert_eq!(f.sink.issue_type, 2_097_936);
    }

    #[test]
    fn modern_syntax_carries_taint_too() {
        assert_eq!(
            one("const h = location.hash; el.innerHTML = `<b>${h}</b>`;").0,
            "location.hash"
        );
        assert_eq!(
            one("const v = location.hash ?? ''; document.write(v);").0,
            "location.hash"
        );
    }

    #[test]
    fn a_named_query_parameter_carries_the_query_strings_taint() {
        // Source and sink in one statement, and through a variable.
        for code in [
            "document.getElementById('o').innerHTML = new URLSearchParams(location.search).get('q');",
            "const p = new URLSearchParams(window.location.search); el.innerHTML = p.get('q');",
            "const q = new URL(location.href).searchParams.get('q'); document.write('<b>' + q);",
            "el.innerHTML = new window.URLSearchParams(location.hash.slice(1)).getAll('q')[0];",
        ] {
            assert_eq!(flows(code).len(), 1, "{code}: {:?}", flows(code));
        }
        // A decoded parameter used as the whole URL is not the page's own
        // URL any more, so the same-context rule does not drop it.
        assert_eq!(
            one("location = new URL(location.href).searchParams.get('next');").1,
            "location"
        );
        // Written as text it is DOM data manipulation (Burp's table lists
        // `textContent` under it, for every source), not XSS.
        let text = findings("el.textContent = new URLSearchParams(location.search).get('q');");
        let types: Vec<u32> = text.iter().map(|f| f.sink.issue_type).collect();
        assert_eq!(types, [5_247_488]);
        // The safe twins: encoded first, not from the URL, or only a part
        // of the URL object that is not the query.
        for code in [
            "el.innerHTML = encodeURIComponent(new URLSearchParams(location.search).get('q'));",
            "el.innerHTML = escapeHtml(new URLSearchParams(location.search).get('q'));",
            "el.innerHTML = new URLSearchParams('q=1').get('q');",
            "el.innerHTML = new Map(location.search).get('q');",
            "el.innerHTML = new URLSearchParams(location.search).has('q');",
            "el.innerHTML = new URL(location.href).port;",
        ] {
            assert!(flows(code).is_empty(), "{code}: {:?}", flows(code));
        }
    }

    #[test]
    fn a_reflected_value_is_the_only_source_of_a_literal_analysis() {
        let payload = "wpk3x9q2m1";
        let flows = |code: &str| -> Vec<(String, String)> {
            findings_from_literal(code, payload)
                .into_iter()
                .map(|f| (f.source.display.clone(), f.sink.display.clone()))
                .collect()
        };
        // The submitted value came back as a string and reaches a sink.
        let found = flows("var q = 'wpk3x9q2m1'; document.write('<b>' + q);");
        assert_eq!(
            found,
            [(
                "the value submitted in the request".to_string(),
                "document.write()".to_string()
            )]
        );
        // Through a function, like any other flow.
        assert_eq!(
            flows("function s(m) { el.innerHTML = m; } s(\"wpk3x9q2m1\");").len(),
            1
        );
        // A literal that only contains the value, or another value, is not it.
        assert!(flows("var q = 'x wpk3x9q2m1'; document.write(q);").is_empty());
        assert!(flows("var q = 'other'; document.write(q);").is_empty());
        // Reflected but never reaching a sink.
        assert!(flows("var q = 'wpk3x9q2m1'; console.log(q);").is_empty());
        // The built-in sources are not used in this mode.
        assert!(flows("document.write(location.hash);").is_empty());
        assert!(findings_from_literal("document.write('');", "").is_empty());
    }

    #[test]
    fn random_and_cyclic_code_terminates() {
        // A cycle of assignments must not loop.
        assert_eq!(
            flows("var a = location.hash; var b = a; a = b; b = a + b; document.write(b);").len(),
            1
        );
        bolero::check!().for_each(|bytes: &[u8]| {
            let text = String::from_utf8_lossy(bytes);
            for f in findings(&text) {
                assert!(f.sink_at.1 <= text.len() && f.source_at.1 <= text.len());
            }
        });
    }
}
