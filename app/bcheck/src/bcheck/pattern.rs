//! The regular expressions of a check. BChecks are written for Java's regex
//! engine; this reads them for the `regex` crate, and refuses what it cannot
//! run the same way.

use regex::Regex;

use super::{Interpol, Part};

/// A regex as the check writes it, compiled when the check is loaded unless
/// it has holes that only a run can fill.
#[derive(Debug, Clone)]
pub struct Pattern {
    pub text: Interpol,
    compiled: Option<Regex>,
}

/// A regex that is not valid, or that the `regex` crate cannot run.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("bad regex `{pattern}`: {reason}")]
pub struct PatternError {
    pattern: String,
    /// One line.
    reason: String,
}

impl PartialEq for Pattern {
    fn eq(&self, other: &Self) -> bool {
        self.text == other.text
    }
}

impl Pattern {
    pub(super) fn new(text: Interpol) -> Result<Self, PatternError> {
        let compiled = match text.parts.as_slice() {
            [] => Some(compile("")?),
            [Part::Text(t)] => Some(compile(t)?),
            _ => None,
        };
        Ok(Pattern { text, compiled })
    }

    pub(super) fn compiled(&self) -> Option<&Regex> {
        self.compiled.as_ref()
    }
}

/// Compile a Java pattern.
pub(super) fn compile(java: &str) -> Result<Regex, PatternError> {
    let bad = |reason: &str| PatternError {
        pattern: java.to_string(),
        reason: reason.to_string(),
    };
    let pattern = translate(java).ok_or_else(|| bad("possessive quantifiers are not supported"))?;
    Regex::new(&pattern).map_err(|e| {
        // A syntax error's text draws the pattern above its reason.
        let text = e.to_string();
        let reason = text.lines().last().unwrap_or_default();
        bad(reason.trim_start_matches("error: "))
    })
}

/// What the `regex` crate would read as something else than Java does:
/// `\<` and `\>` (a word's start and end there, plain characters in Java),
/// `--` and `~~` in a class (set operators there), and possessive
/// quantifiers (`x++` is a nested repetition there), which it cannot run:
/// `None`.
fn translate(java: &str) -> Option<String> {
    let mut out = String::with_capacity(java.len());
    let mut chars = java.chars().peekable();
    // Depth of `[...]`, and whether the next `]` is its first character.
    let mut class = 0usize;
    let mut class_start = false;
    let mut prev = None;
    let mut in_braces = false;
    let mut quantified = false;
    while let Some(c) = chars.next() {
        let at_class_start = std::mem::take(&mut class_start);
        let after_quantifier = std::mem::take(&mut quantified);
        let before = prev.replace(c);
        if c == '\\' {
            prev = None;
            match chars.next() {
                Some(n @ ('<' | '>')) => out.push(n),
                Some(n) => {
                    out.push('\\');
                    out.push(n);
                    // `\p{L}`, `\x{41}`: these braces are not a quantifier.
                    if matches!(n, 'p' | 'P' | 'x') && chars.peek() == Some(&'{') {
                        for b in chars.by_ref() {
                            out.push(b);
                            if b == '}' {
                                break;
                            }
                        }
                    }
                }
                None => out.push('\\'),
            }
            continue;
        }
        if class > 0 {
            match c {
                '[' => {
                    class += 1;
                    class_start = true;
                }
                '^' if at_class_start && before == Some('[') => class_start = true,
                ']' if !at_class_start => class -= 1,
                '-' | '~' if before == Some(c) => out.push('\\'),
                _ => {}
            }
        } else {
            match c {
                '[' => {
                    class = 1;
                    class_start = true;
                }
                '+' if after_quantifier => return None,
                '?' if after_quantifier || before == Some('(') => {}
                '*' | '+' | '?' => quantified = true,
                '{' => in_braces = true,
                '}' => quantified = std::mem::take(&mut in_braces),
                _ => {}
            }
        }
        out.push(c);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pattern_means_what_it_means_in_java() {
        let is_match = |p: &str, s: &str| compile(p).unwrap().is_match(s);
        assert!(is_match(r"^\<b\>$", "<b>"));
        assert!(!is_match(r"\<b\>", "a b c"));
        // `+--` is the range from `+` to `-`, which holds the comma.
        assert!(is_match(r"^[+--]$", ","));
        assert!(is_match(r"^[]a^]+$", "]a^"));
        assert!(is_match(r"^\p{L}+\x{41}+$", "bcAA"));
        assert!(is_match(r"^a+?b{2}?c*?$", "abb"));
        assert!(is_match(r"^[a+]+[b?]+$", "a+b?"));
    }

    #[test]
    fn what_the_engine_cannot_run_is_an_error() {
        for p in [
            r"a(?=b)", r"(?<!a)b", r"(a)\1", r"\d++", r"a*+", r"a?+", r"a{2,3}+", "(",
        ] {
            let e = compile(p).unwrap_err().to_string();
            assert!(e.starts_with(&format!("bad regex `{p}`: ")), "{e}");
            assert!(!e.contains('\n'), "{e}");
        }
    }
}
