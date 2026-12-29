//! Match and replace in the replays of one identity (#1752), as Autorize has
//! it: a regular expression over the URL, each header line or the body.

use std::sync::LazyLock;

use regex::bytes::Regex;
use serde::{Deserialize, Serialize};
use webprobe_support::util;

use super::message::{REDACTED, names_secret, split_message};

/// Rules of one identity at most.
pub const MAX_REPLACEMENTS: usize = 16;

/// The part of a request a rule looks at.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Part {
    /// The path and query of the request line.
    #[default]
    Url,
    /// Each header line, "Name: value". A line replaced by nothing goes.
    Header,
    Body,
}

impl Part {
    pub const ALL: [Part; 3] = [Part::Url, Part::Header, Part::Body];

    pub fn label(self) -> &'static str {
        match self {
            Part::Url => "URL path and query",
            Part::Header => "Header line",
            Part::Body => "Body",
        }
    }
}

/// One rule. An empty expression does nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Replacement {
    pub part: Part,
    /// A regular expression.
    pub find: String,
    /// What each match becomes; `$1` or `${1}` stands for a group.
    pub with: String,
}

impl Replacement {
    /// The credentials the rule puts in, told by the names beside them
    /// ("token=…", "Authorization: Bearer …") or by what it looks for. They
    /// are not saved in the project and are taken out of kept messages.
    pub(super) fn secrets(&self) -> Vec<String> {
        static NAMED: LazyLock<regex::Regex> = LazyLock::new(|| {
            regex::Regex::new(r#"([\w.\-]+)"?\s*[=:]\s*"?([^&;",\r\n]+)"#).expect("a fixed pattern")
        });
        // What a group stands for comes from the request itself.
        static GROUP: LazyLock<regex::Regex> =
            LazyLock::new(|| regex::Regex::new(r"\$(?:\w+|\{\w+\})").expect("a fixed pattern"));
        let mut found: Vec<&str> = (NAMED.captures_iter(&self.with))
            .filter_map(|c| Some((c.get(1)?.as_str(), c.get(2)?.as_str())))
            .filter(|(name, _)| names_secret(name))
            .map(|(_, value)| value)
            .collect();
        let mut sought =
            (self.find).split(|c: char| !(c.is_ascii_alphanumeric() || "_-".contains(c)));
        if found.is_empty() && sought.any(names_secret) {
            found.push(&self.with);
        }
        let mut out = Vec::new();
        for value in found {
            for text in GROUP.split(value).map(str::trim).filter(|t| !t.is_empty()) {
                out.push(text.to_string());
                // The token of "Bearer token" or "sid=token" is one by itself.
                let parts = [text.rsplit_once(' '), text.split_once('=')];
                out.extend(parts.into_iter().flatten().map(|(_, own)| own.to_string()));
            }
        }
        out
    }

    /// Whether its text was left out when the project was saved.
    pub(super) fn is_blanked(&self) -> bool {
        self.with.contains(REDACTED)
    }
}

/// Why rules cannot be used, or their result cannot be sent.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(super) enum ReplaceError {
    #[error("{MAX_REPLACEMENTS} replacements at most")]
    TooMany,
    #[error("the expression {0:?} does not compile")]
    Expression(String),
    #[error("a replacement in the URL or a header holds a line break")]
    LineBreak,
    #[error("the replaced URL is not a path that can be sent")]
    NotAPath,
}

/// An identity's rules, compiled.
pub(super) struct Replacements(Vec<(Part, Regex, Vec<u8>)>);

impl Replacements {
    pub(super) fn parse(rules: &[Replacement]) -> Result<Self, ReplaceError> {
        if rules.len() > MAX_REPLACEMENTS {
            return Err(ReplaceError::TooMany);
        }
        let mut compiled = Vec::new();
        for rule in rules.iter().filter(|r| !r.find.is_empty()) {
            let re =
                Regex::new(&rule.find).map_err(|_| ReplaceError::Expression(rule.find.clone()))?;
            if rule.part != Part::Body && rule.with.contains(['\r', '\n']) {
                return Err(ReplaceError::LineBreak);
            }
            compiled.push((rule.part, re, rule.with.clone().into_bytes()));
        }
        Ok(Replacements(compiled))
    }

    /// `request` with the rules applied in their order, or why the result
    /// cannot be sent.
    pub(super) fn apply(&self, request: Vec<u8>) -> Result<Vec<u8>, ReplaceError> {
        if self.0.is_empty() {
            return Ok(request);
        }
        // A chunked body is put in one piece, so that it can be looked into.
        let request = webprobe_codec::plain_body::plain_body(&request);
        let (lines, body) = split_message(&request);
        let Some((first, headers)) = lines.split_first() else {
            return Ok(request.into_owned());
        };
        let words: Vec<&[u8]> = first.splitn(3, |b| *b == b' ').collect();
        let [method, target, version] = words[..] else {
            return Ok(request.into_owned());
        };
        let mut target = target.to_vec();
        let mut headers: Vec<Vec<u8>> = headers.iter().map(|h| h.to_vec()).collect();
        let mut new_body = body.to_vec();
        for (part, re, with) in &self.0 {
            let replaced = |text: &[u8]| re.replace_all(text, with.as_slice()).into_owned();
            match part {
                Part::Url => target = replaced(&target),
                Part::Header => {
                    for line in &mut headers {
                        *line = replaced(line);
                    }
                    headers.retain(|line| !line.is_empty());
                }
                Part::Body => new_body = replaced(&new_body),
            }
        }
        if !target.starts_with(b"/") || target.iter().any(|b| *b <= b' ' || *b == 0x7f) {
            return Err(ReplaceError::NotAPath);
        }
        let mut out = [method, target.as_slice(), version].join(&b' ');
        out.extend_from_slice(b"\r\n");
        for line in &headers {
            out.extend_from_slice(line);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(&new_body);
        if new_body != body && (!body.is_empty() || !new_body.is_empty()) {
            let length = new_body.len().to_string();
            out = util::replace_or_add_header(&out, "Content-Length", &length);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn applied(rules: &[(Part, &str, &str)], request: &str) -> Result<String, ReplaceError> {
        let rules: Vec<Replacement> = rules
            .iter()
            .map(|(part, find, with)| Replacement {
                part: *part,
                find: find.to_string(),
                with: with.to_string(),
            })
            .collect();
        let out = Replacements::parse(&rules)?.apply(request.as_bytes().to_vec())?;
        Ok(String::from_utf8(out).unwrap())
    }

    const POST: &str =
        "POST /a/5?x=5 HTTP/1.1\r\nHost: h\r\nX-Role: admin\r\nContent-Length: 7\r\n\r\nid=5&b=";

    #[test]
    fn each_part_is_replaced_by_itself_and_the_length_follows() {
        let got = applied(&[(Part::Url, r"/a/(\d)", "/b/${1}7")], POST);
        assert_eq!(got.unwrap(), POST.replace("/a/5?", "/b/57?"));
        let got = applied(&[(Part::Header, "(?i)^x-role: .*", "X-Role: user")], POST);
        assert_eq!(got.unwrap(), POST.replace("admin", "user"));
        let got = applied(&[(Part::Header, "^X-Role:.*", "")], POST);
        assert_eq!(got.unwrap(), POST.replace("X-Role: admin\r\n", ""));
        let got = applied(&[(Part::Body, "5", "1234")], POST);
        let want = POST
            .replace("id=5&b=", "id=1234&b=")
            .replace("Length: 7", "Length: 10");
        assert_eq!(got.unwrap(), want);
    }

    #[test]
    fn rules_run_in_order_and_an_empty_one_does_nothing() {
        let rules = [
            (Part::Url, "5", "6"),
            (Part::Url, "", "x"),
            (Part::Url, "6", "7"),
        ];
        assert_eq!(
            applied(&rules, POST).unwrap(),
            POST.replace("/a/5?x=5", "/a/7?x=7")
        );
        assert_eq!(applied(&[(Part::Url, "", "x")], POST).unwrap(), POST);
    }

    #[test]
    fn what_cannot_be_sent_is_refused() {
        for with in ["/a b", "http://other/", ""] {
            assert!(
                applied(&[(Part::Url, "^.*$", with)], POST).is_err(),
                "{with}"
            );
        }
        assert!(applied(&[(Part::Url, "(", "")], POST).is_err());
        assert!(applied(&[(Part::Header, "a", "b\r\nX: 1")], POST).is_err());
    }
}
