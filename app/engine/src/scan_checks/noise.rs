//! Whether an answer differs from what a server gives anyway, when part of
//! every answer is new each time (a request id, a nonce, a clock).

use serde_json::{Map, Value, json};

/// Whether `other` differs from `same`, several answers to one and the same
/// request, in something those have in common.
///
/// When they are all alike, any difference counts. When they are not, only
/// JSON can be told apart: what changes among them is left out, and the rest
/// is compared. Other text that changes by itself proves nothing.
pub(super) fn differs_beyond_noise(same: &[&str], other: &str) -> bool {
    if same.windows(2).all(|w| w[0] == w[1]) {
        return same.first().is_some_and(|s| *s != other);
    }
    let Some(parsed) = same.iter().map(|s| parse(s)).collect::<Option<Vec<_>>>() else {
        return false;
    };
    parse(other).is_none_or(|o| value_differs(&parsed.iter().collect::<Vec<_>>(), &o))
}

/// JSON text, also after a Socket.IO packet type (`0{"sid":...}`).
fn parse(text: &str) -> Option<Value> {
    let data = text.trim_start_matches(|c: char| c.is_ascii_digit());
    let kind = &text[..text.len() - data.len()];
    if kind.is_empty() || !data.starts_with(['{', '[']) {
        return serde_json::from_str(text).ok();
    }
    Some(json!({ "type": kind, "data": serde_json::from_str::<Value>(data).ok()? }))
}

fn value_differs(same: &[&Value], other: &Value) -> bool {
    if same.windows(2).all(|w| w[0] == w[1]) {
        return same.first().is_some_and(|s| *s != other);
    }
    // Only an object that always has the same fields can be looked into; an
    // array or a set of keys that changes is noise as a whole.
    let Some(objects) = same
        .iter()
        .map(|v| v.as_object())
        .collect::<Option<Vec<_>>>()
    else {
        return false;
    };
    if !objects.windows(2).all(|w| same_fields(w[0], w[1])) {
        return false;
    }
    other.as_object().is_none_or(|other| {
        !same_fields(objects[0], other)
            || other.iter().any(|(k, v)| {
                let same: Vec<_> = objects.iter().filter_map(|o| o.get(k)).collect();
                value_differs(&same, v)
            })
    })
}

fn same_fields(a: &Map<String, Value>, b: &Map<String, Value>) -> bool {
    a.len() == b.len() && a.keys().all(|k| b.contains_key(k))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_what_never_changes_by_itself_counts() {
        let same = [
            r#"{"id":"a1","user":"alice"}"#,
            r#"{"id":"b2","user":"alice"}"#,
        ];
        assert!(!differs_beyond_noise(
            &same,
            r#"{"user":"alice","id":"c3"}"#
        ));
        assert!(differs_beyond_noise(&same, r#"{"id":"c3","user":null}"#));
        assert!(differs_beyond_noise(&same, r#"{"id":"c3"}"#));
        assert!(differs_beyond_noise(&same, "sign in"));
        // An id inside an array, or as a key.
        let same = [r#"{"log":[{"id":1}],"n":0}"#, r#"{"log":[{"id":2}],"n":0}"#];
        assert!(!differs_beyond_noise(&same, r#"{"log":[],"n":0}"#));
        assert!(differs_beyond_noise(&same, r#"{"log":[],"n":1}"#));
        assert!(!differs_beyond_noise(
            &[r#"{"a1":0}"#, r#"{"b2":0}"#],
            r#"{"c3":0}"#
        ));
    }

    #[test]
    fn a_socket_io_packet_is_read_past_its_type() {
        let same = [r#"0{"sid":"a","wait":5}"#, r#"0{"sid":"b","wait":5}"#];
        assert!(!differs_beyond_noise(&same, r#"0{"sid":"c","wait":5}"#));
        assert!(differs_beyond_noise(&same, r#"4{"sid":"c","wait":5}"#));
        assert!(differs_beyond_noise(
            &same,
            r#"0{"sid":"c","wait":5,"user":"alice"}"#
        ));
    }

    #[test]
    fn text_is_compared_only_when_it_is_always_the_same() {
        assert!(differs_beyond_noise(
            &["hello alice", "hello alice"],
            "sign in"
        ));
        assert!(!differs_beyond_noise(&["hello", "hello"], "hello"));
        assert!(!differs_beyond_noise(&["id 1", "id 2"], "id 3"));
        assert!(!differs_beyond_noise(&["", "{}"], "x"));
    }
}
