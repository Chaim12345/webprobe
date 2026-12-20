//! S-04, stage S3: the execution-order filter. Burp drops a path whose
//! statements cannot run in the path's order (research §1.4,
//! "Feasibility"). This is a narrower test that only drops a step that
//! provably ran before the one the value came from:
//!
//! * **Top level.** The top-level statements of the scripts that run in
//!   document order run once, one after another. A value evaluated in one
//!   of them cannot reach an evaluation in an earlier one, whatever it
//!   passed through in between.
//! * **Inside a function.** The statements of a function body run in
//!   order in one call. A value that went from one of them to another of
//!   the same function through nothing but that function's own variables
//!   stayed in one call, so it cannot reach an earlier statement.
//!
//! Everything inside one such statement (a loop, a block) counts as one
//! place, so code that repeats is never judged. Class bodies, event
//! handler attributes and scripts that run late (`defer`, `async`,
//! modules) have no order here.

use oxc_ast::ast::{ArrowFunctionBody, ArrowFunctionExpression, ClassBody, Function, Program};
use oxc_ast_visit::{Visit, walk};
use oxc_semantic::{Scoping, SymbolId};
use oxc_syntax::scope::{ScopeFlags, ScopeId};
use std::collections::HashMap;

/// Where an expression is evaluated: the function it is directly in (0 is
/// the program) and the start of the statement of that function's body
/// (or of the program) it lies in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Place {
    pub region: usize,
    pub statement: u32,
}

impl Place {
    pub fn top_level(self) -> bool {
        self.region == 0
    }
}

struct Region {
    start: u32,
    end: u32,
    parent: Option<usize>,
    /// A class body: when its code runs is not known here.
    unordered: bool,
    /// The statements directly in the body, in source order.
    statements: Vec<(u32, u32)>,
}

/// The functions and statements of a program, for [`Places::of`].
pub(super) struct Places<'u> {
    regions: Vec<Region>,
    by_scope: HashMap<ScopeId, usize>,
    /// Parts of the program whose top level has no order.
    unordered: &'u [(usize, usize)],
    open: Vec<usize>,
}

impl<'u> Places<'u> {
    pub fn of_program(program: &Program<'_>, unordered: &'u [(usize, usize)]) -> Self {
        let mut places = Places {
            regions: vec![Region {
                start: 0,
                end: u32::MAX,
                parent: None,
                unordered: false,
                statements: program
                    .body
                    .iter()
                    .map(|s| {
                        let span = oxc_span::GetSpan::span(s);
                        (span.start, span.end)
                    })
                    .collect(),
            }],
            by_scope: HashMap::new(),
            unordered,
            open: vec![0],
        };
        places.visit_program(program);
        places
    }

    fn enter(&mut self, start: u32, end: u32, unordered: bool, statements: Vec<(u32, u32)>) {
        self.regions.push(Region {
            start,
            end,
            parent: self.open.last().copied(),
            unordered,
            statements,
        });
        self.open.push(self.regions.len() - 1);
    }

    /// Where the expression starting at `at` is evaluated, when that has
    /// an order.
    pub fn of(&self, at: u32) -> Option<Place> {
        // Regions are in source order of their starts; the innermost one
        // holding `at` is the last that starts at or before it, or one of
        // its ancestors.
        let mut index = self.regions.partition_point(|r| r.start <= at) - 1;
        while self.regions[index].end <= at {
            index = self.regions[index].parent?;
        }
        let region = &self.regions[index];
        if region.unordered {
            return None;
        }
        if index == 0
            && self
                .unordered
                .iter()
                .any(|(start, end)| (*start..*end).contains(&(at as usize)))
        {
            return None;
        }
        let next = region.statements.partition_point(|(start, _)| *start <= at);
        // Before the first statement (a parameter default): the start.
        let statement = match next.checked_sub(1).map(|i| region.statements[i]) {
            Some((start, end)) if at < end => start,
            _ => region.start,
        };
        Some(Place {
            region: index,
            statement,
        })
    }

    /// The function `symbol` is a variable of (0: the program).
    pub fn region_of_symbol(&self, scoping: &Scoping, symbol: SymbolId) -> usize {
        scoping
            .scope_ancestors(scoping.symbol_scope_id(symbol))
            .find_map(|scope| self.by_scope.get(&scope).copied())
            .unwrap_or(0)
    }
}

impl<'a> Visit<'a> for Places<'_> {
    fn visit_function(&mut self, it: &Function<'a>, flags: ScopeFlags) {
        let statements = it.body.as_ref().map_or_else(Vec::new, |body| {
            body.statements
                .iter()
                .map(|s| {
                    let span = oxc_span::GetSpan::span(s);
                    (span.start, span.end)
                })
                .collect()
        });
        self.enter(it.span.start, it.span.end, false, statements);
        if let Some(scope) = it.scope_id.get() {
            self.by_scope.insert(scope, self.regions.len() - 1);
        }
        walk::walk_function(self, it, flags);
        self.open.pop();
    }

    fn visit_arrow_function_expression(&mut self, it: &ArrowFunctionExpression<'a>) {
        // `x => expr` has no statements: all of it is one place.
        let statements = match &it.body {
            ArrowFunctionBody::FunctionBody(body) => body
                .statements
                .iter()
                .map(|s| {
                    let span = oxc_span::GetSpan::span(s);
                    (span.start, span.end)
                })
                .collect(),
            _ => Vec::new(),
        };
        self.enter(it.span.start, it.span.end, false, statements);
        if let Some(scope) = it.scope_id.get() {
            self.by_scope.insert(scope, self.regions.len() - 1);
        }
        walk::walk_arrow_function_expression(self, it);
        self.open.pop();
    }

    fn visit_class_body(&mut self, it: &ClassBody<'a>) {
        self.enter(it.span.start, it.span.end, true, Vec::new());
        walk::walk_class_body(self, it);
        self.open.pop();
    }
}
