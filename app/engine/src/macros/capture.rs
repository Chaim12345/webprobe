//! Burp's custom parameters: where a value stands in a macro step's response.

use super::{percent_decode, percent_encode_preset};
use webprobe_support::util;

/// A value taken from a step's response.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Capture {
    pub name: String,
    pub place: Place,
    /// Not looked for in the headers (Burp's "Exclude HTTP headers").
    pub body_only: bool,
    /// Burp's "Extracted value is URL-encoded": it is decoded when taken, and
    /// encoded again where the request needs that.
    pub url_encoded: bool,
}

/// Where a value stands.
#[derive(Clone, Debug, PartialEq)]
pub enum Place {
    /// What the expression's first group matches, or all it matches when it
    /// has none.
    Expression(String),
    Between(Start, End),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Start {
    /// Behind this text, as it is written.
    After(String),
    /// So many bytes from the start of the response, headers included.
    Offset(usize),
}

#[derive(Clone, Debug, PartialEq)]
pub enum End {
    /// In front of this text, or at the end of the response without it.
    Before(String),
    Length(usize),
}

impl Default for Place {
    fn default() -> Self {
        Self::Expression(String::new())
    }
}

impl Capture {
    pub fn expression(name: impl Into<String>, expression: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            place: Place::Expression(expression.into()),
            ..Self::default()
        }
    }

    /// The value in `response`. None for a place that is empty, not a valid
    /// expression, or not there.
    pub(super) fn find(&self, response: &[u8]) -> Option<String> {
        let from = match self.body_only {
            true => util::find_head_end(response)?,
            false => 0,
        };
        let value = match &self.place {
            Place::Expression(expression) if expression.is_empty() => return None,
            Place::Expression(expression) => {
                let text = String::from_utf8_lossy(&response[from..]);
                // `.` stands for a line end too, as in Burp.
                let expression = regex::RegexBuilder::new(expression)
                    .dot_matches_new_line(true)
                    .build()
                    .ok()?;
                let found = expression.captures(&text)?;
                let value = found.get(1).or_else(|| found.get(0))?;
                value.as_str().to_string()
            }
            Place::Between(start, end) => {
                let at = match start {
                    Start::After(text) if text.is_empty() => return None,
                    Start::After(text) => {
                        from + util::find_sub(&response[from..], text.as_bytes())? + text.len()
                    }
                    Start::Offset(at) => *at,
                };
                let rest = response.get(at..).filter(|rest| !rest.is_empty())?;
                let len = match end {
                    End::Before(text) if text.is_empty() => None,
                    End::Before(text) => util::find_sub(rest, text.as_bytes()),
                    End::Length(len) => Some(*len),
                };
                let len = len.unwrap_or(rest.len()).min(rest.len());
                String::from_utf8_lossy(&rest[..len]).into_owned()
            }
        };
        Some(match self.url_encoded {
            true => util::url_decode(&value),
            false => value,
        })
    }

    /// Whether `capture=name:expression` says all of it.
    fn is_plain(&self) -> bool {
        matches!(self.place, Place::Expression(_)) && !self.body_only && !self.url_encoded
    }

    /// One item of `cut=`: `name:start:end`, then `:body` and `:decode`. The
    /// start is `=text`, `@offset` or `~expression`, the end `=text` or
    /// `+length`.
    fn cut(&self) -> String {
        let (start, end) = match &self.place {
            Place::Expression(e) => (format!("~{}", word(e)), String::new()),
            Place::Between(start, end) => (
                match start {
                    Start::After(text) => format!("={}", word(text)),
                    Start::Offset(at) => format!("@{at}"),
                },
                match end {
                    End::Before(text) => format!("={}", word(text)),
                    End::Length(len) => format!("+{len}"),
                },
            ),
        };
        let body = if self.body_only { ":body" } else { "" };
        let decode = if self.url_encoded { ":decode" } else { "" };
        format!("{}:{start}:{end}{body}{decode}", word(&self.name))
    }

    /// [`Self::cut`] read back.
    fn from_cut(item: &str) -> Option<Self> {
        let mut parts = item.split(':');
        let name = percent_decode(parts.next()?);
        let (start, end) = (parts.next()?, parts.next().unwrap_or_default());
        let place = if let Some(expression) = start.strip_prefix('~') {
            Place::Expression(percent_decode(expression))
        } else {
            let start = match start.strip_prefix('@') {
                Some(at) => Start::Offset(at.parse().ok()?),
                None => Start::After(percent_decode(start.strip_prefix('=')?)),
            };
            let end = match end.strip_prefix('+') {
                Some(len) => End::Length(len.parse().ok()?),
                None => End::Before(percent_decode(end.strip_prefix('=')?)),
            };
            Place::Between(start, end)
        };
        let flags: Vec<&str> = parts.collect();
        Some(Self {
            name,
            place,
            body_only: flags.contains(&"body"),
            url_encoded: flags.contains(&"decode"),
        })
    }
}

/// `text` without what separates the parts of an item.
fn word(text: &str) -> String {
    percent_encode_preset(text).replace(':', "%3A")
}

/// The words of a step line for `captures`, each with a blank before it.
/// Their order is kept, as the first of a name is the one that counts.
pub(super) fn write(captures: &[Capture]) -> String {
    let mut out = String::new();
    for run in captures.chunk_by(|a, b| a.is_plain() == b.is_plain()) {
        let items: Vec<String> = run
            .iter()
            .map(|c| match &c.place {
                Place::Expression(e) if c.is_plain() => {
                    format!("{}:{}", word(&c.name), percent_encode_preset(e))
                }
                _ => c.cut(),
            })
            .collect();
        let kind = if run[0].is_plain() { "capture" } else { "cut" };
        out.push_str(&format!(" {kind}={}", items.join(",")));
    }
    out
}

/// What the word `word` of a step line adds, if it is one of [`write`]'s.
pub(super) fn read(word: &str) -> Option<Vec<Capture>> {
    if let Some(list) = word.strip_prefix("cut=") {
        return Some(list.split(',').filter_map(Capture::from_cut).collect());
    }
    let items = word.strip_prefix("capture=")?.split(',');
    let plain = items.filter_map(|item| {
        let (name, expression) = item.split_once(':')?;
        Some(Capture::expression(
            percent_decode(name),
            percent_decode(expression),
        ))
    });
    Some(plain.collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nX-Token: hdr-5678\r\n\r\n\
        <a value=\"one\"><b sid='Ab%2B99'>X-Token: end";

    #[test]
    fn an_expression_reaches_over_a_line_end() {
        let page = b"HTTP/1.1 200 OK\r\n\r\n<input name=token\n value='T-1'>";
        let token = Capture::expression("t", "token.*?value='([^']*)'");
        assert_eq!(token.find(page).as_deref(), Some("T-1"));
    }

    fn between(start: Start, end: End) -> Capture {
        Capture {
            name: "t".into(),
            place: Place::Between(start, end),
            ..Capture::default()
        }
    }

    fn after(text: &str, end: End) -> Capture {
        between(Start::After(text.into()), end)
    }

    /// What Burp takes for the same settings
    /// (qa/burp-captures-2026-12-24/macro-custom-params/notes.md).
    #[test]
    fn a_value_is_found_where_burp_finds_it() {
        let before = |text: &str| End::Before(text.into());
        let find = |c: &Capture| c.find(RESPONSE);
        let some = |text: &str| Some(text.to_string());
        assert_eq!(find(&after("value=\"", before("\""))), some("one"));
        assert_eq!(find(&after("X-Token: ", before("\r\n"))), some("hdr-5678"));
        assert_eq!(find(&after("X-Token: ", End::Length(3))), some("hdr"));
        // The text is not an expression, and its case counts.
        assert_eq!(find(&after("value=.", before("\""))), None);
        assert_eq!(find(&after("x-token: ", before("\r\n"))), None);
        // A delimiter that does not come: the rest of the response.
        assert_eq!(
            find(&after("sid='", before("|"))),
            some("Ab%2B99'>X-Token: end")
        );

        let mut c = after("X-Token: ", before("\r\n"));
        c.body_only = true;
        assert_eq!(find(&c), some("end"));
        c.place = Place::Expression("(?i)x-token: ([a-z]+)".into());
        assert_eq!(find(&c), some("end"));
        c.body_only = false;
        assert_eq!(find(&c), some("hdr"));

        let at = RESPONSE.windows(2).position(|w| w == b"Ab").unwrap();
        let mut c = between(Start::Offset(at), End::Length(7));
        assert_eq!(find(&c), some("Ab%2B99"));
        // The offset counts the headers, whether they are looked at or not.
        (c.body_only, c.url_encoded) = (true, true);
        assert_eq!(find(&c), some("Ab+99"));
        // Outside the response, and nothing to look for.
        assert_eq!(find(&between(Start::Offset(9999), End::Length(1))), None);
        assert_eq!(
            find(&between(Start::Offset(0), End::Length(usize::MAX))).map(|v| v.len()),
            Some(RESPONSE.len())
        );
        assert_eq!(find(&after("", End::Length(4))), None);
        assert_eq!(find(&Capture::default()), None);
    }

    #[test]
    fn a_step_line_keeps_every_kind_and_their_order() {
        let odd = "a:b, c%\r\n=+@~\u{a0}é";
        let mut all = vec![
            Capture::expression("one", r"(?i)x:(\w+), \d"),
            after(odd, End::Before(odd.into())),
            between(Start::Offset(255), End::Length(7)),
            Capture::expression("two", "y"),
        ];
        for (n, c) in all.clone().into_iter().enumerate() {
            all.push(Capture {
                name: format!("{odd}{n}"),
                body_only: n != 1,
                url_encoded: n != 2,
                ..c
            });
        }
        let line = write(&all);
        let words: Vec<&str> = line.split_whitespace().collect();
        let back: Vec<Capture> = words.iter().filter_map(|w| read(w)).flatten().collect();
        assert_eq!(back, all, "{line}");
        assert_eq!(words.len(), 4, "{line}");
        assert_eq!(read("derive=a"), None);
        assert_eq!(read("cut=a,b:@x:+1,c:@1:nothing"), Some(Vec::new()));
    }
}
