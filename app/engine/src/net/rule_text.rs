// The net -> conversion tags boundary: what the proxy and the session rules
// need to make the text of a rule when the user has conversion tags expanded
// there. Conversion tags register it at startup (`conversion_tags::install`);
// net does not name them. Unregistered means no rule expands a tag.

use std::sync::OnceLock;

use webprobe_analysis::rules::Replacements;
use webprobe_session::ws_rules::WsReplacements;

use super::Shared;

/// What a `{name}` in a session rule's value stands for.
pub type Named<'a> = dyn Fn(&str) -> Option<String> + 'a;

/// Why the text of a rule could not be made.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct NotMade(pub String);

/// What net needs from the conversion tags.
pub trait RuleText: Send + Sync {
    /// Makes the replacements of the match and replace rules for requests
    /// and responses; None when the user has not switched tags on there.
    fn replacements<'a>(&self, shared: &'a Shared) -> Option<Box<dyn Replacements + 'a>>;
    /// The same for the rules for WebSocket messages, under the same switch.
    fn ws_replacements<'a>(&self, shared: &'a Shared) -> Option<Box<dyn WsReplacements + 'a>>;
    /// The text a session rule sets, from `value` as the rule holds it and
    /// the request it is set on; an error says why it cannot be made. None
    /// when the user has not switched tags on for session rules: the value
    /// is then filled as it always was.
    fn session_value(
        &self,
        shared: &Shared,
        value: &str,
        request: &[u8],
        named: &Named<'_>,
    ) -> Option<Result<String, NotMade>>;
}

static RULE_TEXT: OnceLock<&'static dyn RuleText> = OnceLock::new();

/// Register the conversion tags; a second call is ignored.
pub fn set_rule_text(text: &'static dyn RuleText) {
    let _ = RULE_TEXT.set(text);
}

/// The registered conversion tags, None before registration.
pub fn rule_text() -> Option<&'static dyn RuleText> {
    RULE_TEXT.get().copied()
}
