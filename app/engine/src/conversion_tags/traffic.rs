//! Tags that came into a Repeater tab with somebody else's text: a request
//! from the history, a redirection, a pasted URL. They are text, and stay
//! text whenever the tab is sent: a page could otherwise have one of the
//! user's own tags, with the key in it, work on words of the page's choice.
//!
//! A tab remembers their names, so its request is shown and kept as it came,
//! and the switch can go on or off later. The user's own tags in the same tab
//! work, unless they have a name that also came with the traffic.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use super::{TagError, TagTool, is_name_byte, marker, prepare, switched_on};
use crate::net::Shared;
use webprobe_support::sync::Mutex;

type Names = BTreeSet<String>;

crate::net::tool_slot!(
    /// By the id of the tab, for the tabs that have any.
    TextTags(Mutex<BTreeMap<u64, Names>>)
);

/// The name behind a marker; `@` for the escape `<@@`.
fn name_at(rest: &[u8]) -> Cow<'_, str> {
    if rest.first() == Some(&b'@') {
        return Cow::Borrowed("@");
    }
    let end = rest.iter().position(|b| !is_name_byte(*b));
    String::from_utf8_lossy(&rest[..end.unwrap_or(rest.len())])
}

/// The names of the tags in `text`, and `@` when it holds an escape.
fn names_in(text: &[u8]) -> Names {
    let first = |rest: &[u8]| (rest.first()).is_some_and(|c| *c == b'@' || c.is_ascii_alphabetic());
    (0..text.len())
        .filter_map(|i| marker(&text[i..]).map(|(len, _)| &text[i + len..]))
        .filter(|rest| first(rest))
        .map(|rest| name_at(rest).into_owned())
        .collect()
}

/// [`names_in`] for a tab that is not open yet, as a project keeps them.
pub fn names(text: &[u8]) -> Vec<String> {
    names_in(text).into_iter().collect()
}

fn add(shared: &Shared, tab: u64, names: Names) {
    if !names.is_empty() {
        let slot = shared.tool_state.get_or_insert::<TextTags>();
        slot.lock().entry(tab).or_default().extend(names);
    }
}

/// `text`, which the user did not write, is now in tab `tab`.
pub fn came_with_traffic(shared: &Shared, tab: u64, text: &[u8]) {
    add(shared, tab, names_in(text));
}

/// A command rewrote the tab's request, for example by decoding a part of it:
/// the tags that only the new text has are not the user's either.
pub fn came_out_of_a_change(shared: &Shared, tab: u64, before: &[u8], after: &[u8]) {
    let known = names_in(before);
    let new = names_in(after).into_iter().filter(|n| !known.contains(n));
    add(shared, tab, new.collect());
}

/// Tab `to` is a copy of tab `from`.
pub fn copy(shared: &Shared, from: u64, to: u64) {
    add(shared, to, names_of(shared, from));
}

/// What a project keeps of tab `tab`.
pub fn saved(shared: &Shared, tab: u64) -> Vec<String> {
    names_of(shared, tab).into_iter().collect()
}

/// Tab `tab` as the project has it.
pub fn restore(shared: &Shared, tab: u64, names: &[String]) {
    add(shared, tab, names.iter().cloned().collect());
}

fn names_of(shared: &Shared, tab: u64) -> Names {
    let slot = shared.tool_state.get_or_insert::<TextTags>();
    slot.lock().get(&tab).cloned().unwrap_or_default()
}

/// The request of tab `tab` as [`prepare`] has to get it: what came with the
/// traffic is escaped. Unchanged when Repeater's switch is off.
pub fn escaped<'a>(shared: &Shared, tab: u64, request: &'a [u8]) -> Cow<'a, [u8]> {
    if !switched_on(shared, TagTool::Repeater) {
        return Cow::Borrowed(request);
    }
    escape_named(request, &names_of(shared, tab))
}

fn escape_named<'a>(text: &'a [u8], names: &Names) -> Cow<'a, [u8]> {
    if names.is_empty() {
        return Cow::Borrowed(text);
    }
    let mut out = Vec::with_capacity(text.len() + 8);
    let mut i = 0;
    while i < text.len() {
        let Some((len, _)) = marker(&text[i..]) else {
            out.push(text[i]);
            i += 1;
            continue;
        };
        out.extend_from_slice(&text[i..i + len]);
        if names.contains(name_at(&text[i + len..]).as_ref()) {
            out.push(b'@');
        }
        i += len;
    }
    if out.len() == text.len() {
        return Cow::Borrowed(text);
    }
    Cow::Owned(out)
}

/// [`prepare`] for Repeater's tab `tab`: the expanded request, or None when
/// it goes as it is.
pub fn prepare_tab(
    shared: &Shared,
    tab: Option<u64>,
    request: &[u8],
    update_content_length: bool,
) -> Result<Option<Vec<u8>>, TagError> {
    let text = match tab {
        Some(tab) => escaped(shared, tab, request),
        None => Cow::Borrowed(request),
    };
    let made = prepare(shared, TagTool::Repeater, &text, update_content_length)?;
    // Only escaped and read back: nothing was expanded.
    Ok(super::changed(made).filter(|made| made != request))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn on() -> std::sync::Arc<Shared> {
        let shared = Shared::in_memory();
        switch(&shared, true);
        shared
    }

    fn switch(shared: &Shared, on: bool) {
        let mut settings = crate::tool_settings::get(shared);
        settings.repeater_expand_tags = on;
        crate::tool_settings::set(shared, settings);
    }

    fn sent(shared: &Shared, tab: u64, text: &str) -> String {
        let made = prepare_tab(shared, Some(tab), text.as_bytes(), false).unwrap();
        String::from_utf8(made.unwrap_or_else(|| text.into())).unwrap()
    }

    #[test]
    fn a_tag_that_came_with_the_traffic_is_text() {
        let shared = on();
        let planted = "/?a=<@base64-encode>x</@base64-encode>&b=<@@hex>&c=<@nope>&d=<@ 1";
        came_with_traffic(&shared, 1, planted.as_bytes());
        assert_eq!(sent(&shared, 1, planted), planted);
        assert!(
            prepare_tab(&shared, Some(1), planted.as_bytes(), false)
                .unwrap()
                .is_none()
        );
        // The user's own tag next to it, and around it (url-encode takes every
        // character).
        let own = format!("{planted}<@url-encode>&</@url-encode>");
        assert_eq!(sent(&shared, 1, &own), format!("{planted}%26"));
        let around = "<@url-encode><@nope></@url-encode>";
        assert_eq!(sent(&shared, 1, around), "%3c%40%6e%6f%70%65%3e");
        // Another tab has nothing to do with it.
        assert_eq!(
            sent(&shared, 2, "<@base64-encode>x</@base64-encode>"),
            "eA=="
        );
    }

    #[test]
    fn the_switch_can_go_on_later() {
        let shared = Shared::in_memory();
        let planted = "<@base64-encode>x</@base64-encode>";
        came_with_traffic(&shared, 1, planted.as_bytes());
        assert_eq!(escaped(&shared, 1, planted.as_bytes()), planted.as_bytes());
        switch(&shared, true);
        assert_eq!(sent(&shared, 1, planted), planted);
    }

    #[test]
    fn a_decoded_part_a_copy_and_a_saved_tab_keep_it() {
        let shared = on();
        let text = "<@hex>x</@hex>";
        came_out_of_a_change(&shared, 1, b"<@url-encode>%3C@hex%3E", text.as_bytes());
        copy(&shared, 1, 2);
        assert_eq!(saved(&shared, 2), ["hex"]);
        restore(&shared, 3, &saved(&shared, 2));
        for tab in 1..=3 {
            assert_eq!(sent(&shared, tab, text), text);
        }
        // What the user had there before stays a tag.
        assert_eq!(sent(&shared, 1, "<@url-encode>&</@url-encode>"), "%26");
    }
}
