//! S-04 stage S2: intraprocedural taint, from a source to a sink.
//!
//! Burp's engine (research §1.4) links AST nodes and symbols with "hops",
//! one small rule per node type, then walks from each source to a sink.
//! This is those rules without the interprocedural ones (argument to
//! parameter, return to call) and without the execution-order filter,
//! which are stage S3. So a flow through a user function is not found,
//! and a flow whose statements cannot run in that order is not dropped.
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
//! * a preserver call: the declared argument, or the receiver, -> the call.
//!
//! Beyond Burp's grammar: a template literal's expressions -> the literal,
//! and `??` like `||`. Burp cannot parse either.

use super::marks::{Mark, marks_in};
use super::tables::{Context, Declaration, Role};
use oxc_allocator::Allocator;
use oxc_ast::ast::{
    AssignmentExpression, AssignmentTarget, BinaryExpression, BindingPattern, CallExpression,
    ComputedMemberExpression, ConditionalExpression, Expression, IdentifierReference,
    LogicalExpression, ParenthesizedExpression, SequenceExpression, StaticMemberExpression,
    TemplateLiteral, VariableDeclarator,
};
use oxc_ast_visit::{Visit, walk};
use oxc_parser::Parser;
use oxc_semantic::{Scoping, SemanticBuilder, SymbolId};
use oxc_span::{GetSpan, SourceType, Span};
use oxc_syntax::operator::BinaryOperator;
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

struct Builder<'s, 'a> {
    scoping: &'s Scoping,
    source: &'a str,
    hops: HashMap<Node, Vec<(Node, bool)>>,
}

impl Builder<'_, '_> {
    /// `strong`: through a `true` preserver (research §1.5).
    fn hop(&mut self, from: Node, to: Node, strong: bool) {
        if from != to {
            self.hops.entry(from).or_default().push((to, strong));
        }
    }

    fn symbol_of(&self, identifier: &IdentifierReference) -> Node {
        identifier
            .reference_id
            .get()
            .and_then(|id| self.scoping.get_reference(id).symbol_id())
            .map_or_else(|| Node::Global(identifier.name.to_string()), Node::Symbol)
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
        self.hop(symbol, expr(it.span), false);
    }

    fn visit_static_member_expression(&mut self, it: &StaticMemberExpression<'a>) {
        self.hop(
            Node::Property(it.property.name.to_string()),
            expr(it.span),
            false,
        );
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
        walk::walk_conditional_expression(self, it);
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
        walk::walk_call_expression(self, it);
    }
}

/// Most hops one path may have, and most steps one program's search may
/// take: a guard on pathological code until the time budget of stage S5.
const MAX_PATH: usize = 200;
const MAX_STEPS: usize = 2_000_000;

/// Every source-to-sink flow in `program_source`, one per pair of source
/// read and sink value, in source order of the sink.
pub fn findings(program_source: &str) -> Vec<Finding> {
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, program_source, SourceType::cjs()).parse();
    if parsed.panicked {
        return Vec::new();
    }
    let all: Vec<Mark> = marks_in(program_source, &parsed.program);
    let semantic = SemanticBuilder::new().build(&parsed.program).semantic;
    let mut builder = Builder {
        scoping: semantic.scoping(),
        source: program_source,
        hops: HashMap::new(),
    };
    builder.visit_program(&parsed.program);
    let hops = builder.hops;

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
        let mut stack: Vec<(Node, usize, bool)> = vec![(start.clone(), 0, false)];
        let mut path: Vec<Node> = vec![start.clone()];
        let mut on_path: HashSet<Node> = HashSet::from([start]);
        let mut reported: HashSet<(Node, bool)> = HashSet::new();
        while let Some((node, next, strong)) = stack.last().cloned() {
            steps += 1;
            if steps > MAX_STEPS {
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
                Some((to, hop_strong)) => {
                    if let Some(top) = stack.last_mut() {
                        top.1 += 1;
                    }
                    if path.len() < MAX_PATH && on_path.insert(to.clone()) {
                        path.push(to.clone());
                        stack.push((to, 0, strong || hop_strong));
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
    fn flows_cross_script_blocks_through_globals_but_not_user_functions() {
        let units = [
            "var token = location.hash;",
            "function show() { document.getElementById('o').innerHTML = token; }",
        ];
        assert_eq!(one(&units.join("\n;\n")).0, "location.hash");
        // Stage S3: argument to parameter, and return to call.
        assert!(flows("function w(x) { document.write(x); } w(location.hash);").is_empty());
        assert!(flows("function g() { return location.hash; } document.write(g());").is_empty());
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
