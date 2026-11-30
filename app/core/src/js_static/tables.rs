//! S-04 stage S2: Burp's declarations of taint sources, sinks and
//! preservers (research §2), and how a declaration matches code (§2.1).
//!
//! The data is `tables.tsv`, generated from the decoded tables in
//! `docs/specs/R-13-static-js-analysis.research.md` by
//! `scripts/gen-js-static-tables.py`: 69 sources, 290 sinks, 51
//! preservers, one line per receiver pattern, odd entries included.

use std::sync::OnceLock;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Source,
    Sink,
    Preserver,
}

/// What kind of code a declaration names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A property read (source) or a property assigned to (sink).
    Property,
    /// A function call: an argument of it (sink) or its result (preserver).
    Call,
}

/// Where a value comes from or goes to. A source and a sink in the same
/// context other than `None` are not reported unless a `true` preserver
/// lies between them (research §1.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Context {
    None,
    Url,
    Cookie,
    QueryString,
}

#[derive(Debug)]
pub struct Declaration {
    pub role: Role,
    pub kind: Kind,
    pub member: String,
    /// `None`: a bare identifier (`eval`, `location`). Otherwise a pattern
    /// in which `*` stands for any text.
    pub receiver: Option<String>,
    /// Argument index; -1 is the receiver (preservers only).
    pub arg: Option<i32>,
    pub context: Context,
    /// Sources: 1 = cookie, 2 = `window.name`. Sinks: 4 = jQuery `$()`.
    /// Preservers: 1 = a `true` preserver.
    pub flag: u8,
    /// A sink's base issue type (Burp's numeric type of the DOM variant).
    pub issue_type: u32,
    /// How Burp names the source or sink in an issue.
    pub display: String,
    /// The whole expression text this declaration matches.
    pattern: regex::Regex,
}

impl Declaration {
    /// Whether the source text of an identifier or member expression is
    /// what this declaration names. The match is on the text, as in Burp:
    /// `window["location"]` and an alias of `document` do not match.
    pub fn matches(&self, expression_text: &str) -> bool {
        self.pattern.is_match(expression_text)
    }
}

/// `receiver.member` as a whole-text pattern: `.` is literal, `*` is any
/// text (research §2.1, `Zi4t`).
fn pattern(receiver: Option<&str>, member: &str) -> regex::Regex {
    let text = match receiver {
        Some(receiver) => format!("{receiver}.{member}"),
        None => member.to_string(),
    };
    let body: String = text
        .split('*')
        .map(regex::escape)
        .collect::<Vec<_>>()
        .join(".*");
    // `(?s)`: a receiver may span lines.
    regex::Regex::new(&format!("(?s)^{body}$")).expect("an escaped pattern is valid")
}

fn parse(line: &str) -> Declaration {
    let f: Vec<&str> = line.split('\t').collect();
    assert_eq!(f.len(), 9, "tables.tsv line: {line}");
    let role = match f[0] {
        "source" => Role::Source,
        "sink" => Role::Sink,
        _ => Role::Preserver,
    };
    // A preserver line has an empty receiver for a bare function
    // (`unescape`); sources and sinks likewise.
    let receiver = (!f[3].is_empty()).then(|| f[3].to_string());
    Declaration {
        role,
        kind: if f[1] == "call" {
            Kind::Call
        } else {
            Kind::Property
        },
        member: f[2].to_string(),
        pattern: pattern(receiver.as_deref(), f[2]),
        receiver,
        arg: f[4].parse().ok(),
        context: match f[5] {
            "URL" => Context::Url,
            "COOKIE" => Context::Cookie,
            "QUERY_STRING" => Context::QueryString,
            _ => Context::None,
        },
        flag: f[6].parse().unwrap_or(0),
        issue_type: f[7].parse().unwrap_or(0),
        display: f[8].to_string(),
    }
}

/// The one source of a reflected or stored analysis (research §3): a
/// string in the page's scripts equal to the value the scanner submitted.
/// It matches no expression text; the taint pass marks the literals itself.
pub fn literal_source() -> &'static Declaration {
    static LITERAL: OnceLock<Declaration> = OnceLock::new();
    LITERAL.get_or_init(|| Declaration {
        role: Role::Source,
        kind: Kind::Property,
        member: String::new(),
        receiver: None,
        arg: None,
        context: Context::None,
        flag: 0,
        issue_type: 0,
        display: "the value submitted in the request".into(),
        pattern: regex::Regex::new("^\\b$").expect("a valid pattern"),
    })
}

/// Every declaration, in Burp's order: sources, sinks, preservers.
pub fn declarations() -> &'static [Declaration] {
    static ALL: OnceLock<Vec<Declaration>> = OnceLock::new();
    ALL.get_or_init(|| {
        include_str!("tables.tsv")
            .lines()
            .filter(|l| !l.is_empty())
            .map(parse)
            .collect()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn count(role: Role) -> usize {
        declarations().iter().filter(|d| d.role == role).count()
    }

    #[test]
    fn the_table_has_burps_sizes() {
        assert_eq!(
            (
                count(Role::Source),
                count(Role::Sink),
                count(Role::Preserver)
            ),
            (69, 290, 51)
        );
        // Per family, as the research lists them (§2.3).
        let family = |ty: u32| declarations().iter().filter(|d| d.issue_type == ty).count();
        assert_eq!(family(2_097_936), 28, "XSS");
        assert_eq!(family(2_097_952), 18, "JavaScript injection");
        assert_eq!(family(2_098_000), 7, "local file path manipulation");
        assert_eq!(family(5_243_152), 140, "open redirection");
        assert_eq!(family(5_246_720), 36, "HTML5 storage manipulation");
        assert_eq!(family(5_247_488), 26, "DOM data manipulation");
    }

    fn find(role: Role, text: &str) -> Vec<&'static Declaration> {
        declarations()
            .iter()
            .filter(|d| d.role == role && d.matches(text))
            .collect()
    }

    #[test]
    fn matching_is_on_the_text_of_the_expression() {
        // No receiver: the bare identifier only.
        let bare = find(Role::Source, "location");
        assert_eq!(bare.len(), 1);
        assert_eq!(
            (bare[0].context, bare[0].display.as_str()),
            (Context::Url, "location")
        );
        // A named receiver, and `*.` for any prefix.
        assert_eq!(
            find(Role::Source, "document.location.hash")[0].display,
            "document.location.hash"
        );
        let framed = find(Role::Source, "frames[0].window.location.search");
        assert_eq!(framed.len(), 1);
        assert_eq!(framed[0].context, Context::QueryString);
        assert_eq!(framed[0].display, "window.location.search");
        // Flags: cookie = 1, window.name = 2.
        assert_eq!(find(Role::Source, "document.cookie")[0].flag, 1);
        assert_eq!(find(Role::Source, "top.name")[0].flag, 2);
        // `*` alone is any receiver; the member may hold a wildcard too.
        assert!(
            find(Role::Sink, "el.innerHTML")
                .iter()
                .any(|d| d.issue_type == 2_097_936)
        );
        assert!(
            find(Role::Sink, "a.b.onclick")
                .iter()
                .any(|d| d.member == "on*")
        );
        // Textual: other spellings and aliases do not match.
        assert!(find(Role::Source, "window[\"location\"]").is_empty());
        assert!(find(Role::Source, "d.URL").is_empty());
        assert!(find(Role::Source, "mylocation").is_empty());
        // `*window` style patterns are not anchored at a dot.
        assert!(find(Role::Source, "x.mywindow.name").is_empty());
    }

    #[test]
    fn sinks_and_preservers_carry_their_argument() {
        let write = find(Role::Sink, "document.write");
        assert_eq!((write[0].kind, write[0].arg), (Kind::Call, Some(0)));
        let eval = find(Role::Sink, "eval");
        assert!(
            eval.iter()
                .any(|d| d.receiver.is_none() && d.arg == Some(0))
        );
        let decode = find(Role::Preserver, "decodeURIComponent");
        assert_eq!((decode[0].arg, decode[0].flag), (Some(0), 1));
        // A receiver preserver: taint of `x` passes through `x.sub()`.
        let sub = find(Role::Preserver, "x.sub");
        assert_eq!(sub[0].arg, Some(-1));
    }
}
