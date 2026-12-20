//! Hotkey text as Burp and Montoya write it (`Ctrl+Shift+Y`), parsed into
//! modifiers and a key name. The desktop app maps the key name to its own
//! key type; nothing here depends on a UI library.

/// A key with its modifiers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Chord {
    pub ctrl: bool,
    pub shift: bool,
    pub alt: bool,
    /// Command on macOS, the Windows or Super key elsewhere.
    pub meta: bool,
    /// The key: one upper-case letter, a digit, `F1`..`F24`, or a name
    /// such as `Enter`, `Space`, `ArrowUp`, `PageDown`, `Minus`.
    pub key: String,
}

/// Parse `Ctrl+Shift+Y`, `ctrl-alt-f5`, `Alt+Page Down`. `None` when there
/// is no key, more than one key, or a part that is not understood.
pub fn parse(text: &str) -> Option<Chord> {
    let mut chord = Chord::default();
    // `+` separates, but a trailing `+` is the plus key ("Ctrl++").
    let trimmed = text.trim();
    let (body, plus_key) = match trimmed.strip_suffix("++") {
        Some(rest) => (rest, true),
        None if trimmed == "+" => ("", true),
        None => (trimmed, false),
    };
    let parts = body
        .split(['+', '-'])
        .map(str::trim)
        .filter(|p| !p.is_empty());
    for part in parts {
        match part.to_ascii_lowercase().as_str() {
            "ctrl" | "control" => chord.ctrl = true,
            "shift" => chord.shift = true,
            "alt" | "option" | "opt" => chord.alt = true,
            "meta" | "cmd" | "command" | "super" | "win" | "windows" => chord.meta = true,
            _ => {
                if !chord.key.is_empty() {
                    return None;
                }
                chord.key = key_name(part)?;
            }
        }
    }
    if plus_key {
        if !chord.key.is_empty() {
            return None;
        }
        chord.key = "Plus".into();
    }
    (!chord.key.is_empty()).then_some(chord)
}

fn key_name(part: &str) -> Option<String> {
    let lower = part.to_ascii_lowercase().replace([' ', '_'], "");
    let mut chars = part.chars();
    if let (Some(c), None) = (chars.next(), chars.next()) {
        return match c {
            'a'..='z' | 'A'..='Z' => Some(c.to_ascii_uppercase().to_string()),
            '0'..='9' => Some(c.to_string()),
            ',' => Some("Comma".into()),
            '.' => Some("Period".into()),
            '/' => Some("Slash".into()),
            ';' => Some("Semicolon".into()),
            '=' => Some("Equals".into()),
            '[' => Some("OpenBracket".into()),
            ']' => Some("CloseBracket".into()),
            '\\' => Some("Backslash".into()),
            '`' => Some("Backtick".into()),
            '\'' => Some("Quote".into()),
            _ => None,
        };
    }
    if let Some(n) = lower.strip_prefix('f')
        && let Ok(n) = n.parse::<u8>()
        && (1..=24).contains(&n)
    {
        return Some(format!("F{n}"));
    }
    let name = match lower.as_str() {
        "enter" | "return" => "Enter",
        "space" | "spacebar" => "Space",
        "tab" => "Tab",
        "esc" | "escape" => "Escape",
        "backspace" | "back" => "Backspace",
        "delete" | "del" => "Delete",
        "insert" | "ins" => "Insert",
        "home" => "Home",
        "end" => "End",
        "pageup" | "pgup" => "PageUp",
        "pagedown" | "pgdn" | "pgdown" => "PageDown",
        "up" | "arrowup" => "ArrowUp",
        "down" | "arrowdown" => "ArrowDown",
        "left" | "arrowleft" => "ArrowLeft",
        "right" | "arrowright" => "ArrowRight",
        "minus" => "Minus",
        "plus" => "Plus",
        "equals" => "Equals",
        "comma" => "Comma",
        "period" | "dot" => "Period",
        "slash" => "Slash",
        "backslash" => "Backslash",
        "semicolon" => "Semicolon",
        _ => return None,
    };
    Some(name.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chord(ctrl: bool, shift: bool, alt: bool, meta: bool, key: &str) -> Option<Chord> {
        Some(Chord {
            ctrl,
            shift,
            alt,
            meta,
            key: key.into(),
        })
    }

    #[test]
    fn hotkey_text_parses_to_modifiers_and_one_key() {
        assert_eq!(parse("Ctrl+Shift+Y"), chord(true, true, false, false, "Y"));
        assert_eq!(parse("ctrl+shift+u"), chord(true, true, false, false, "U"));
        assert_eq!(
            parse(" Control + Alt + F5 "),
            chord(true, false, true, false, "F5")
        );
        assert_eq!(parse("Cmd+Shift+7"), chord(false, true, false, true, "7"));
        assert_eq!(
            parse("ctrl-alt-pagedown"),
            chord(true, false, true, false, "PageDown")
        );
        assert_eq!(
            parse("Alt+Page Down"),
            chord(false, false, true, false, "PageDown")
        );
        assert_eq!(
            parse("Ctrl+Enter"),
            chord(true, false, false, false, "Enter")
        );
        assert_eq!(parse("Ctrl++"), chord(true, false, false, false, "Plus"));
        assert_eq!(parse("Ctrl+/"), chord(true, false, false, false, "Slash"));
        assert_eq!(parse("F12"), chord(false, false, false, false, "F12"));
        // No key, two keys, or something unknown.
        assert_eq!(parse("Ctrl+Shift"), None);
        assert_eq!(parse("Ctrl+A+B"), None);
        assert_eq!(parse("Ctrl+Banana"), None);
        assert_eq!(parse("F25"), None);
        assert_eq!(parse(""), None);
    }
}
