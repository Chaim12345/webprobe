//! WebSocket match and replace (R-07): Burp's Proxy settings > "WebSocket
//! match and replace rules" (Zcgm; key `proxy.ws_match_replace_rules`,
//! default none; "Only apply to in-scope items" is
//! `proxy.ws_match_replace_disable_out_of_scope`, default off). A rule
//! applies to messages in one direction; its match is a literal string or a
//! regex, and case does not count in either. Text messages are matched as text; binary messages, and text
//! messages that are not UTF-8, byte for byte (a literal as its UTF-8 bytes,
//! a regex over the bytes), so no payload goes through a lossy text
//! conversion.

use serde::{Deserialize, Serialize};
use webprobe_support::util::java_replacement;

/// One rule, under the JSON key names of older Burp versions, which project
/// files have.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsRule {
    pub enabled: bool,
    /// "client_to_server", "server_to_client" or "both". A rule with
    /// another type, from an imported file, applies to nothing.
    pub rule_type: String,
    pub string_match: String,
    pub string_replace: String,
    /// Burp's "is_simple_match": true = literal, false = regex.
    #[serde(default = "yes")]
    pub is_simple_match: bool,
    #[serde(default)]
    pub comment: String,
}

fn yes() -> bool {
    true
}

impl WsRule {
    pub fn new(to_server: bool, string_match: &str, string_replace: &str) -> Self {
        WsRule {
            enabled: true,
            rule_type: if to_server {
                "client_to_server"
            } else {
                "server_to_client"
            }
            .into(),
            string_match: string_match.into(),
            string_replace: string_replace.into(),
            is_simple_match: true,
            comment: String::new(),
        }
    }

    pub fn applies_to(&self, to_server: bool) -> bool {
        match self.rule_type.as_str() {
            "both" => true,
            "client_to_server" => to_server,
            "server_to_client" => !to_server,
            _ => false,
        }
    }

    pub fn type_is_known(&self) -> bool {
        self.applies_to(true) || self.applies_to(false)
    }

    /// Whether the match can be used: a literal, or a regex that compiles.
    pub fn pattern_is_valid(&self) -> bool {
        CompiledWsRules::new(vec![self.clone()]).pattern_is_valid(0)
    }

    /// The label Burp's rule table shows for the type.
    pub fn type_label(&self) -> &'static str {
        match self.rule_type.as_str() {
            "client_to_server" => "Client to server",
            "server_to_client" => "Server to client",
            "both" => "Both directions",
            _ => "Unknown",
        }
    }
}

/// The rule list with each match compiled once (an expression as text and as
/// bytes), when the table is edited. Messages never compile a pattern.
#[derive(Clone, Default)]
pub struct CompiledWsRules {
    rules: Vec<WsRule>,
    text: Vec<Option<regex::Regex>>,
    binary: Vec<Option<regex::bytes::Regex>>,
}

impl CompiledWsRules {
    pub fn new(rules: Vec<WsRule>) -> Self {
        // As in the HTTP rules, case does not count and `.` matches a line
        // end, unless the pattern says otherwise.
        let text = rules
            .iter()
            .map(|r| {
                if r.is_simple_match || r.string_match.is_empty() {
                    return None;
                }
                regex::RegexBuilder::new(&r.string_match)
                    .case_insensitive(true)
                    .dot_matches_new_line(true)
                    .build()
                    .ok()
            })
            .collect();
        let binary = rules
            .iter()
            .map(|r| {
                let literal = r.is_simple_match.then(|| regex::escape(&r.string_match));
                if r.string_match.is_empty() {
                    return None;
                }
                regex::bytes::RegexBuilder::new(literal.as_ref().unwrap_or(&r.string_match))
                    .unicode(!r.is_simple_match)
                    .case_insensitive(true)
                    .dot_matches_new_line(true)
                    .build()
                    .ok()
            })
            .collect();
        Self {
            rules,
            text,
            binary,
        }
    }

    pub fn rules(&self) -> &[WsRule] {
        &self.rules
    }

    /// Whether the match of rule `i` can be used. One that cannot leaves every
    /// message as it is, so whoever shows the rules has to say so.
    pub fn pattern_is_valid(&self, i: usize) -> bool {
        self.rules.get(i).is_none_or(|r| {
            r.string_match.is_empty()
                || self.binary[i].is_some() && (r.is_simple_match || self.text[i].is_some())
        })
    }

    pub fn into_rules(self) -> Vec<WsRule> {
        self.rules
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn extend(&mut self, rules: impl IntoIterator<Item = WsRule>) {
        self.rules.extend(rules);
        *self = Self::new(std::mem::take(&mut self.rules));
    }

    /// Apply the enabled rules for this direction in order; the new payload
    /// when any rule changed it. An empty match adds the replacement at the
    /// end, as Burp's HTTP rules add a header.
    pub fn apply(&self, to_server: bool, binary: bool, payload: &[u8]) -> Option<Vec<u8>> {
        let mut cur = payload.to_vec();
        for (i, r) in self.rules.iter().enumerate() {
            if !r.enabled || !r.applies_to(to_server) {
                continue;
            }
            cur = if r.string_match.is_empty() {
                let mut v = cur;
                v.extend_from_slice(r.string_replace.as_bytes());
                v
            } else if r.is_simple_match {
                match &self.binary[i] {
                    Some(re) => re
                        .replace_all(&cur, regex::bytes::NoExpand(r.string_replace.as_bytes()))
                        .into_owned(),
                    None => cur,
                }
            } else if binary || std::str::from_utf8(&cur).is_err() {
                match &self.binary[i] {
                    Some(re) => {
                        let with = java_replacement(&r.string_replace, re.captures_len());
                        re.replace_all(&cur, with.as_bytes()).into_owned()
                    }
                    None => cur,
                }
            } else {
                match &self.text[i] {
                    Some(re) => {
                        let with = java_replacement(&r.string_replace, re.captures_len());
                        re.replace_all(&String::from_utf8_lossy(&cur), with.as_str())
                            .into_owned()
                            .into_bytes()
                    }
                    None => cur,
                }
            };
        }
        (cur != payload).then_some(cur)
    }
}

impl std::ops::Deref for CompiledWsRules {
    type Target = [WsRule];

    fn deref(&self) -> &Self::Target {
        &self.rules
    }
}

impl From<Vec<WsRule>> for CompiledWsRules {
    fn from(rules: Vec<WsRule>) -> Self {
        Self::new(rules)
    }
}

/// Apply a rule list (compiles it first; long-lived lists use
/// [`CompiledWsRules`]).
pub fn apply(rules: &[WsRule], to_server: bool, binary: bool, payload: &[u8]) -> Option<Vec<u8>> {
    CompiledWsRules::new(rules.to_vec()).apply(to_server, binary, payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_apply_per_direction_to_text_and_binary() {
        let mut rx = WsRule::new(true, r"id=(\d+)", "id=9$1");
        rx.is_simple_match = false;
        let rules = vec![
            WsRule::new(true, "hello", "HELLO"),
            WsRule::new(false, "x", "y"),
            rx,
        ];
        assert_eq!(
            apply(&rules, true, false, b"hello id=1").unwrap(),
            b"HELLO id=91"
        );
        assert_eq!(
            apply(&rules, false, false, b"hello"),
            None,
            "other direction only"
        );
        let both = vec![WsRule {
            rule_type: "both".into(),
            ..WsRule::new(true, "hello", "HELLO")
        }];
        assert_eq!(apply(&both, true, false, b"hello"), Some(b"HELLO".to_vec()));
        assert_eq!(
            apply(&both, false, false, b"hello"),
            Some(b"HELLO".to_vec())
        );
        // Binary: bytes around the match survive, invalid UTF-8 included.
        let bin = [0xff, b'h', b'e', b'l', b'l', b'o', 0x80, 0x00];
        assert_eq!(
            apply(&rules, true, true, &bin).unwrap(),
            [0xff, b'H', b'E', b'L', b'L', b'O', 0x80, 0x00]
        );
        // So do those of a text message that is not UTF-8.
        assert_eq!(
            apply(&rules, true, false, b"\xffid=1\x80").unwrap(),
            b"\xffid=91\x80"
        );
        assert_eq!(apply(&rules, true, false, b"\xffno\x80"), None);
        let mut off = rules.clone();
        off.iter_mut().for_each(|r| r.enabled = false);
        assert_eq!(apply(&off, true, false, b"hello"), None);
        let v = serde_json::to_value(&rules[0]).unwrap();
        for k in [
            "enabled",
            "rule_type",
            "string_match",
            "string_replace",
            "is_simple_match",
            "comment",
        ] {
            assert!(v.get(k).is_some(), "{k}");
        }
    }

    /// #2367, #2368: read as Burp reads them.
    #[test]
    fn case_line_ends_and_groups_are_read_as_in_the_http_rules() {
        let regex = |m: &str, with: &str| WsRule {
            is_simple_match: false,
            ..WsRule::new(true, m, with)
        };
        for binary in [false, true] {
            let run = |rule: WsRule, payload: &str| {
                let out = apply(&[rule], true, binary, payload.as_bytes());
                out.map(|out| String::from_utf8(out).unwrap())
            };
            let some = |text: &str| Some(text.to_string());
            assert_eq!(
                run(WsRule::new(true, "Token", "$1"), "a tOKEN b"),
                some("a $1 b")
            );
            assert_eq!(run(regex("(ID)=1", "$1abc"), "id=1;"), some("idabc;"));
            assert_eq!(run(regex("<A>.*</A>", "-"), "<a>\r\n1\n</a>"), some("-"));
            assert_eq!(run(regex("(?-i)ID", "-"), "id"), None);
        }
    }

    /// #1810: a rule that cannot work can be told from one that can.
    #[test]
    fn an_unusable_rule_applies_to_nothing_and_says_so() {
        let mut bad = WsRule::new(true, "a(", "x");
        assert!(bad.pattern_is_valid(), "a literal");
        bad.is_simple_match = false;
        assert!(!bad.pattern_is_valid());
        let unknown = WsRule {
            rule_type: "both_ways".into(),
            ..WsRule::new(true, "a", "x")
        };
        assert!(!unknown.type_is_known() && WsRule::new(false, "a", "x").type_is_known());
        let rules = CompiledWsRules::new(vec![bad, unknown, WsRule::new(true, "a", "b")]);
        assert_eq!(
            [0, 1, 2, 3].map(|i| rules.pattern_is_valid(i)),
            [false, true, true, true]
        );
        assert_eq!(rules.apply(true, false, b"a("), Some(b"b(".to_vec()));
        assert_eq!(rules.apply(false, false, b"a("), None);
    }

    #[test]
    fn compiled_rules_match_the_free_helper_and_freeze() {
        let mut rx = WsRule::new(true, r"id=(\d+)", "id=9$1");
        rx.is_simple_match = false;
        let rules = vec![
            WsRule::new(true, "hello", "HELLO"),
            WsRule::new(false, "x", "y"),
            rx,
        ];
        let compiled = CompiledWsRules::new(rules.clone());
        for payload in [
            b"hello id=1".as_slice(),
            b"nothing".as_slice(),
            b"x".as_slice(),
        ] {
            for to_server in [true, false] {
                for binary in [true, false] {
                    assert_eq!(
                        compiled.apply(to_server, binary, payload),
                        apply(&rules, to_server, binary, payload)
                    );
                }
            }
        }
        let mut later = rules.clone();
        later[0].string_replace = "BYE".into();
        assert_eq!(
            compiled.apply(true, false, b"hello"),
            Some(b"HELLO".to_vec())
        );
        assert_ne!(
            apply(&later, true, false, b"hello"),
            Some(b"HELLO".to_vec())
        );

        let mut live = CompiledWsRules::default();
        assert!(live.is_empty());
        live.extend([WsRule::new(true, "", "-tail")]);
        assert_eq!(live.apply(true, false, b"ab"), Some(b"ab-tail".to_vec()));
    }
}
