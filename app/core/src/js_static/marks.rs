//! S-04 stage S2: where a program reads a source, writes a sink or calls
//! a preserver (research §1.4 phases 1 and 3, §2.1).
//!
//! This only locates them. Connecting a source to a sink is the taint
//! engine, which is not written yet.

use super::tables::{Declaration, Kind, Role, declarations};
use oxc_allocator::Allocator;
use oxc_ast::ast::{
    AssignmentExpression, AssignmentTarget, CallExpression, Expression, IdentifierReference,
    StaticMemberExpression,
};
use oxc_ast_visit::{Visit, walk};
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType, Span};
use std::collections::HashSet;

/// One place in the program a declaration applies to.
#[derive(Clone, Copy, Debug)]
pub struct Mark {
    pub declaration: &'static Declaration,
    /// The tainted or tainting expression, as offsets into the program
    /// source: the read expression (source), the assigned value or the
    /// argument (sink), the whole call (preserver).
    pub start: usize,
    pub end: usize,
}

struct Marker<'s> {
    source: &'s str,
    /// Expressions that are the callee of a call: not property reads.
    callees: HashSet<Span>,
    /// Identifiers that are the object of a member access: not bare.
    objects: HashSet<Span>,
    marks: Vec<Mark>,
}

impl Marker<'_> {
    fn text(&self, span: Span) -> &str {
        self.source
            .get(span.start as usize..span.end as usize)
            .unwrap_or_default()
    }

    fn push(&mut self, declaration: &'static Declaration, span: Span) {
        self.marks.push(Mark {
            declaration,
            start: span.start as usize,
            end: span.end as usize,
        });
    }

    fn matching(&self, role: Role, kind: Kind, text: &str) -> Vec<&'static Declaration> {
        declarations()
            .iter()
            .filter(|d| d.role == role && d.kind == kind && d.matches(text))
            .collect()
    }

    /// A property read: an identifier or member expression that is not
    /// being called.
    fn read(&mut self, span: Span) {
        if self.callees.contains(&span) {
            return;
        }
        for d in self.matching(Role::Source, Kind::Property, self.text(span)) {
            self.push(d, span);
        }
    }
}

impl<'a> Visit<'a> for Marker<'_> {
    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        let callee = call.callee.span();
        self.callees.insert(callee);
        let name = self.text(callee).to_string();
        for d in self.matching(Role::Sink, Kind::Call, &name) {
            // The sink is one argument of the call.
            let argument = d
                .arg
                .and_then(|n| call.arguments.get(usize::try_from(n).ok()?));
            if let Some(argument) = argument {
                self.push(d, argument.span());
            }
        }
        for d in self.matching(Role::Preserver, Kind::Call, &name) {
            self.push(d, call.span);
        }
        walk::walk_call_expression(self, call);
    }

    fn visit_assignment_expression(&mut self, assignment: &AssignmentExpression<'a>) {
        let named = matches!(
            assignment.left,
            AssignmentTarget::AssignmentTargetIdentifier(_)
                | AssignmentTarget::StaticMemberExpression(_)
        );
        if named {
            let target = self.text(assignment.left.span()).to_string();
            for d in self.matching(Role::Sink, Kind::Property, &target) {
                // The sink is the value assigned.
                self.push(d, assignment.right.span());
            }
        }
        walk::walk_assignment_expression(self, assignment);
    }

    fn visit_static_member_expression(&mut self, member: &StaticMemberExpression<'a>) {
        if let Expression::Identifier(object) = &member.object {
            self.objects.insert(object.span);
        }
        self.read(member.span);
        walk::walk_static_member_expression(self, member);
    }

    fn visit_identifier_reference(&mut self, identifier: &IdentifierReference<'a>) {
        // Bare: not the object of a member access (research §2.1).
        if !self.objects.contains(&identifier.span) {
            self.read(identifier.span);
        }
    }
}

/// Every source, sink and preserver site of `program_source`, in source
/// order. Empty when it does not parse.
pub fn marks(program_source: &str) -> Vec<Mark> {
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, program_source, SourceType::cjs()).parse();
    if parsed.panicked {
        return Vec::new();
    }
    marks_in(program_source, &parsed.program)
}

/// [`marks`] for a program that is already parsed from `program_source`.
pub(super) fn marks_in(program_source: &str, program: &oxc_ast::ast::Program) -> Vec<Mark> {
    let mut marker = Marker {
        source: program_source,
        callees: HashSet::new(),
        objects: HashSet::new(),
        marks: Vec::new(),
    };
    marker.visit_program(program);
    marker.marks.sort_by_key(|m| (m.start, m.end));
    marker.marks
}

#[cfg(test)]
mod tests {
    use super::*;

    /// (role, the marked text, the declaration's display string).
    fn seen(source: &str, role: Role) -> Vec<(String, String)> {
        marks(source)
            .into_iter()
            .filter(|m| m.declaration.role == role)
            .map(|m| {
                (
                    source[m.start..m.end].to_string(),
                    m.declaration.display.clone(),
                )
            })
            .collect()
    }

    #[test]
    fn sources_are_property_reads_not_calls_or_other_spellings() {
        let source = "var a = location.hash; var b = document.cookie; var c = window.name;\n\
                      var d = location; location.reload(); var e = window['location'];\n\
                      var doc = document; var f = doc.URL; var g = mylocation;";
        assert_eq!(
            seen(source, Role::Source),
            [
                ("location.hash".into(), "location.hash".into()),
                ("document.cookie".into(), "document.cookie".into()),
                ("window.name".into(), "window.name".into()),
                // A bare `location` read; the one in `location.reload()`
                // is the object of a member access, so it is not.
                ("location".into(), "location".into()),
            ]
        );
    }

    #[test]
    fn sinks_are_assigned_values_and_call_arguments() {
        let source = "el.innerHTML = a + '<b>';\n\
                      document.write(x, y);\n\
                      eval(code);\n\
                      location = next;\n\
                      el.insertAdjacentHTML('beforeend', html);\n\
                      box.onclick = handler;\n\
                      document.write();";
        let sinks = seen(source, Role::Sink);
        let texts: Vec<&str> = sinks.iter().map(|(t, _)| t.as_str()).collect();
        // The value assigned, the declared argument; a call without that
        // argument marks nothing.
        assert_eq!(texts, ["a + '<b>'", "x", "code", "next", "html", "handler"]);
        assert_eq!(sinks[0].1, "the 'innerHTML' property of a DOM element");
        assert_eq!(sinks[1].1, "document.write()");
        let all = marks(source);
        let type_of = |text: &str| {
            all.iter()
                .find(|m| m.declaration.role == Role::Sink && &source[m.start..m.end] == text)
                .map(|m| m.declaration.issue_type)
        };
        assert_eq!(type_of("a + '<b>'"), Some(2_097_936), "XSS");
        assert_eq!(type_of("code"), Some(2_097_952), "JavaScript injection");
        assert_eq!(type_of("next"), Some(5_243_152), "open redirection");
    }

    #[test]
    fn preservers_mark_the_call() {
        let source = "var q = decodeURIComponent(location.search).substring(1);";
        let preservers = seen(source, Role::Preserver);
        let texts: Vec<&str> = preservers.iter().map(|(t, _)| t.as_str()).collect();
        assert_eq!(
            texts,
            [
                "decodeURIComponent(location.search)",
                "decodeURIComponent(location.search).substring(1)"
            ]
        );
        // The source inside is still a read.
        assert_eq!(seen(source, Role::Source).len(), 1);
    }

    #[test]
    fn code_that_does_not_parse_or_is_random_marks_nothing_or_stays_in_bounds() {
        // The parser recovers where it can; whatever it marks is in bounds.
        let broken = "this is not ( javascript";
        assert!(marks(broken).iter().all(|m| m.end <= broken.len()));
        bolero::check!().for_each(|bytes: &[u8]| {
            let text = String::from_utf8_lossy(bytes);
            for mark in marks(&text) {
                assert!(mark.start <= mark.end && mark.end <= text.len());
            }
        });
    }
}
