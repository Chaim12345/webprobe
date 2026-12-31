//! The message editor's settings as a Burp user options file has them:
//! `misc.http_message_search` and `display.http_message_display`.

use crate::ui_prefs::{Editor, EditorView};
use serde_json::{Map, Value};

type Get = fn(&Editor) -> bool;
type Set = fn(&mut Editor, bool);

/// Where a setting is below `user_options`, how it is read and how set.
const SETTINGS: [([&str; 3], Get, Set); 7] = [
    (
        ["misc", "http_message_search", "case_sensitive_by_default"],
        |e| e.case_sensitive_search,
        |e, on| e.case_sensitive_search = on,
    ),
    (
        ["misc", "http_message_search", "regex_by_default"],
        |e| e.regex_search,
        |e, on| e.regex_search = on,
    ),
    (
        [
            "misc",
            "http_message_search",
            "autoscroll_to_match_by_default",
        ],
        |e| e.scroll_to_match,
        |e, on| e.scroll_to_match = on,
    ),
    (
        ["display", "http_message_display", "highlight_requests"],
        |e| e.highlight_requests,
        |e, on| e.highlight_requests = on,
    ),
    (
        ["display", "http_message_display", "highlight_responses"],
        |e| e.highlight_responses,
        |e, on| e.highlight_responses = on,
    ),
    (
        [
            "display",
            "http_message_display",
            "hide_decoded_text_on_hover",
        ],
        |e| !e.decode_on_hover,
        |e, on| e.decode_on_hover = !on,
    ),
    (
        ["display", "http_message_display", "pretty_print_by_default"],
        |e| e.default_view == EditorView::Pretty,
        |e, on| match (on, e.default_view) {
            (true, _) => e.default_view = EditorView::Pretty,
            (false, EditorView::Pretty) => e.default_view = EditorView::Raw,
            (false, _) => {}
        },
    ),
];

/// Move the settings of `file` that are known here into `editor`. What is
/// left is for the other readers, which name what they do not know: a
/// setting that is not true or false stays.
pub(crate) fn take(file: &mut Value, editor: &mut Editor) {
    let Some(user) = file.get_mut("user_options").and_then(Value::as_object_mut) else {
        return;
    };
    for ([section, group, name], _, set) in SETTINGS {
        let Some(groups) = user.get_mut(section).and_then(Value::as_object_mut) else {
            continue;
        };
        let Some(settings) = groups.get_mut(group).and_then(Value::as_object_mut) else {
            continue;
        };
        if let Some(on) = settings.get(name).and_then(Value::as_bool) {
            set(editor, on);
            settings.remove(name);
        }
        // An empty group would be named as a setting that nothing reads.
        if settings.is_empty() {
            groups.remove(group);
        }
        if groups.is_empty() {
            user.remove(section);
        }
    }
}

/// Write the settings of `editor` into the `user_options` object.
pub(crate) fn put(user: &mut Map<String, Value>, editor: &Editor) {
    let empty = || Value::Object(Map::new());
    for ([section, group, name], get, _) in SETTINGS {
        let groups = user.entry(section).or_insert_with(empty);
        let Some(groups) = groups.as_object_mut() else {
            continue;
        };
        let settings = groups.entry(group).or_insert_with(empty);
        if let Some(settings) = settings.as_object_mut() {
            settings.insert(name.into(), get(editor).into());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_file_is_read_and_what_is_not_known_stays() {
        let mut file = json!({"user_options": {
            "misc": {"http_message_search": {
                "case_sensitive_by_default": true,
                "regex_by_default": true,
                "autoscroll_to_match_by_default": "yes",
            }},
            "display": {"http_message_display": {
                "pretty_print_by_default": false,
                "hide_decoded_text_on_hover": true,
            }},
        }});
        let mut editor = Editor::default();
        take(&mut file, &mut editor);
        let want = Editor {
            case_sensitive_search: true,
            regex_search: true,
            default_view: EditorView::Raw,
            decode_on_hover: false,
            ..Editor::default()
        };
        assert_eq!(editor, want);
        let left = json!({"user_options": {"misc": {"http_message_search": {
            "autoscroll_to_match_by_default": "yes",
        }}}});
        assert_eq!(file, left);
    }

    #[test]
    fn what_is_written_is_read_back() {
        for on in [false, true] {
            let mut editor = Editor::default();
            for (_, _, set) in SETTINGS {
                set(&mut editor, on);
            }
            let mut user = Map::new();
            put(&mut user, &editor);
            let mut file = json!({ "user_options": user });
            let mut back = Editor::default();
            take(&mut file, &mut back);
            assert_eq!(back, editor);
            assert_eq!(file, json!({"user_options": {}}));
        }
    }

    /// Hex is a view that Burp's setting does not know: it is kept when the
    /// setting is off.
    #[test]
    fn the_hex_view_is_kept() {
        let mut editor = Editor {
            default_view: EditorView::Hex,
            ..Editor::default()
        };
        let mut user = Map::new();
        put(&mut user, &editor);
        take(&mut json!({ "user_options": user }), &mut editor);
        assert_eq!(editor.default_view, EditorView::Hex);
    }
}
