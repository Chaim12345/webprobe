//! WebSocket match and replace (R-07): Burp's Proxy settings > "WebSocket
//! match and replace rules" (Zcgm; key `proxy.ws_match_replace_rules`,
//! default none; "Only apply to in-scope items" is
//! `proxy.ws_match_replace_disable_out_of_scope`, default off). A rule
//! applies to messages in one direction; its match is a literal string or a
//! regex. Text messages are matched as text; binary messages, and text
//! messages that are not UTF-8, byte for byte (a literal as its UTF-8 bytes,
//! a regex over the bytes), so no payload goes through a lossy text
//! conversion.

use serde::{Deserialize, Serialize};

/// One rule, under Burp's JSON key names.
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

/// Another way to make the text a rule puts in a message than taking its
/// replacement as written: the engine's conversion tags.
pub trait WsReplacements {
    /// Read the replacement of `rule`, which is number `at` (from 0) in its
    /// list. Asked once for a message the rule matches. `None` when the
    /// replacement cannot be read: the rule then changes nothing.
    fn read<'a>(&'a self, at: usize, rule: &'a WsRule) -> Option<Box<dyn WsMade + 'a>>;
}

/// A replacement that was read, made once for each match.
pub trait WsMade {
    /// The replacement as it goes into the message, which is text when
    /// `text`. `fill` writes one run of the replacement's plain text with
    /// the groups of a regex match filled in. `None` when the text cannot be
    /// made: the rule then changes nothing.
    fn make(&self, text: bool, fill: &dyn Fn(&[u8], &mut Vec<u8>)) -> Option<Vec<u8>>;
}

/// The rule list with each regex compiled once (once as text and once as
/// bytes), when the table is edited. Messages never compile a pattern.
#[derive(Clone, Default)]
pub struct CompiledWsRules {
    rules: Vec<WsRule>,
    text: Vec<Option<regex::Regex>>,
    binary: Vec<Option<regex::bytes::Regex>>,
}

impl CompiledWsRules {
    pub fn new(rules: Vec<WsRule>) -> Self {
        let compile = |r: &WsRule| !r.is_simple_match && !r.string_match.is_empty();
        let text = rules
            .iter()
            .map(|r| {
                compile(r)
                    .then(|| regex::Regex::new(&r.string_match).ok())
                    .flatten()
            })
            .collect();
        let binary = rules
            .iter()
            .map(|r| {
                compile(r)
                    .then(|| regex::bytes::Regex::new(&r.string_match).ok())
                    .flatten()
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
            r.is_simple_match
                || r.string_match.is_empty()
                || (self.text[i].is_some() && self.binary[i].is_some())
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
        self.apply_made(to_server, binary, payload, None)
    }

    /// As [`apply`](Self::apply), with the replacements made by `made` when
    /// there is one.
    pub fn apply_made(
        &self,
        to_server: bool,
        binary: bool,
        payload: &[u8],
        made: Option<&dyn WsReplacements>,
    ) -> Option<Vec<u8>> {
        let mut cur = payload.to_vec();
        for (i, r) in self.rules.iter().enumerate() {
            if !r.enabled || !r.applies_to(to_server) {
                continue;
            }
            if let Some(made) = made {
                if let Some(next) = self.replaced(i, binary, &cur, made) {
                    cur = next;
                }
                continue;
            }
            cur = if r.string_match.is_empty() {
                let mut v = cur;
                v.extend_from_slice(r.string_replace.as_bytes());
                v
            } else if r.is_simple_match {
                replace_bytes(&cur, r.string_match.as_bytes(), r.string_replace.as_bytes())
            } else if binary || std::str::from_utf8(&cur).is_err() {
                match &self.binary[i] {
                    Some(re) => re
                        .replace_all(&cur, r.string_replace.as_bytes())
                        .into_owned(),
                    None => cur,
                }
            } else {
                match &self.text[i] {
                    Some(re) => re
                        .replace_all(&String::from_utf8_lossy(&cur), r.string_replace.as_str())
                        .into_owned()
                        .into_bytes(),
                    None => cur,
                }
            };
        }
        (cur != payload).then_some(cur)
    }

    /// `payload` after rule `i`, its replacements made by `made`; `None`
    /// when the rule matches nothing or a replacement cannot be made.
    fn replaced(
        &self,
        i: usize,
        binary: bool,
        payload: &[u8],
        made: &dyn WsReplacements,
    ) -> Option<Vec<u8>> {
        let rule = &self.rules[i];
        let text = !binary && std::str::from_utf8(payload).is_ok();
        let as_written = |run: &[u8], out: &mut Vec<u8>| out.extend_from_slice(run);
        if rule.string_match.is_empty() {
            let mut out = payload.to_vec();
            out.extend_from_slice(&made.read(i, rule)?.make(text, &as_written)?);
            return Some(out);
        }
        if rule.is_simple_match {
            let needle = rule.string_match.as_bytes();
            if !payload.windows(needle.len()).any(|w| w == needle) {
                return None;
            }
            let with = made.read(i, rule)?.make(text, &as_written)?;
            return Some(replace_bytes(payload, needle, &with));
        }
        // The text regex gives the matches of a text message (its classes
        // are Unicode ones); both take the replacement's groups as bytes.
        let mut out = Vec::with_capacity(payload.len());
        let mut end = 0;
        let mut read = None;
        let mut put = |start: usize, to: usize, fill: &dyn Fn(&[u8], &mut Vec<u8>)| {
            if read.is_none() {
                read = Some(made.read(i, rule)?);
            }
            out.extend_from_slice(&payload[end..start]);
            out.extend_from_slice(&read.as_ref()?.make(text, fill)?);
            end = to;
            Some(())
        };
        match std::str::from_utf8(payload).ok().filter(|_| text) {
            Some(payload) => {
                for caps in self.text[i].as_ref()?.captures_iter(payload) {
                    let all = caps.get(0)?;
                    put(all.start(), all.end(), &|run, out| {
                        let mut filled = String::new();
                        caps.expand(&String::from_utf8_lossy(run), &mut filled);
                        out.extend_from_slice(filled.as_bytes());
                    })?;
                }
            }
            None => {
                for caps in self.binary[i].as_ref()?.captures_iter(payload) {
                    let all = caps.get(0)?;
                    put(all.start(), all.end(), &|run, out| caps.expand(run, out))?;
                }
            }
        }
        read.is_some().then(|| {
            out.extend_from_slice(&payload[end..]);
            out
        })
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

fn replace_bytes(hay: &[u8], needle: &[u8], with: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(hay.len());
    let mut i = 0;
    while i < hay.len() {
        if hay[i..].starts_with(needle) {
            out.extend_from_slice(with);
            i += needle.len();
        } else {
            out.push(hay[i]);
            i += 1;
        }
    }
    out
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
