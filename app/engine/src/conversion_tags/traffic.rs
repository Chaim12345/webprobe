//! Tags that came into a Repeater or Intruder tab with somebody else's text: a request
//! from the history, a redirection, a pasted URL. They are text, and stay
//! text whenever the tab is sent: a page could otherwise have one of the
//! user's own tags, with the key in it, work on words of the page's choice.
//!
//! A tab remembers their names, so its request is shown and kept as it came,
//! and the switch can go on or off later. The user's own tags in the same tab
//! work, unless they have a name that also came with the traffic.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use webprobe_intruder::intruder::Template;

use super::{TagError, TagTool, is_name_byte, marker, prepare, switched_on};
use crate::net::Shared;
use webprobe_support::sync::Mutex;

/// Names of tags that are text; `@` stands for the escape `<@@`.
pub type Names = BTreeSet<String>;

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

/// The names in an Intruder template that the user did not write. The `§`
/// marks can cut a name in two, so it is read with and without them.
pub fn names_in_template(marked: &str) -> Names {
    let mut names = names_in(marked.as_bytes());
    names.extend(names_in(marked.replace('\u{a7}', "").as_bytes()));
    names
}

/// The tags of Repeater tab `tab`, whose request goes into another tool.
pub fn names_for(shared: &Shared, tab: u64) -> Names {
    names_of(shared, tab)
}

/// An Intruder request with its payloads placed, written so that expanding it
/// expands the tags of the template that are the user's, and nothing else: a
/// marker that a payload holds or completes is text, and so is a template's
/// tag whose name is in `names`, also when a payload changes that name.
pub(super) fn place(template: &Template, payloads: &[Option<&[u8]>], names: &Names) -> Vec<u8> {
    let placed = template.render_bytes(payloads);
    if !(0..placed.len()).any(|i| marker(&placed[i..]).is_some()) {
        return placed;
    }
    let plain = template.render_bytes(&vec![None; template.positions()]);
    let parts = template.placed_parts(payloads);
    let part_at = |i: usize| parts.partition_point(|part| part.end <= i);
    let mut out = Vec::with_capacity(placed.len() + 8);
    let mut i = 0;
    while i < placed.len() {
        let Some((len, _)) = marker(&placed[i..]) else {
            out.push(placed[i]);
            i += 1;
            continue;
        };
        out.extend_from_slice(&placed[i..i + len]);
        let text = (part_at(i)..=part_at(i + len - 1)).any(|at| parts[at].payload)
            || names.contains(name_at(&placed[i + len..]).as_ref())
            // Where the marker is in the template with its own values.
            || {
                let at = &parts[part_at(i + len - 1)];
                let after = at.plain_end - (at.end - (i + len));
                names.contains(name_at(&plain[after..]).as_ref())
            };
        if text {
            out.push(b'@');
        }
        i += len;
    }
    out
}

/// `text` with the tags in `names` escaped.
pub fn escape_named<'a>(text: &'a [u8], names: &Names) -> Cow<'a, [u8]> {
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

    /// What an attack sends for `template` when `from_traffic` is what came
    /// into the tab.
    fn attacked(from_traffic: &str, template: &str, payload: Option<&str>) -> String {
        let shared = Shared::in_memory();
        let mut settings = crate::tool_settings::get(&shared);
        settings.intruder_expand_tags = true;
        crate::tool_settings::set(&shared, settings);
        let names = names_in_template(from_traffic);
        let template = Template::parse(template).unwrap();
        let payload = payload.map(str::as_bytes);
        let placed = super::super::place_payloads(&shared, &template, &[payload], &names);
        let sent = prepare(&shared, TagTool::Intruder, &placed, false).unwrap();
        String::from_utf8(sent.into_owned()).unwrap()
    }

    #[test]
    fn an_attack_sends_the_tags_of_the_traffic_as_text() {
        let planted = "/?a=<@ascii-hex-encode>x</@ascii-hex-encode>&b=<@@ascii-hex-encode>&c=1";
        let marked = planted.replace("c=1", "c=§1§");
        assert_eq!(attacked(planted, &marked, None), planted);
        let with = planted.replace("c=1", "c=<@ascii-hex-encode>2");
        assert_eq!(
            attacked(planted, &marked, Some("<@ascii-hex-encode>2")),
            with
        );
        // The user's own tag around the position.
        let own = marked.replace("§1§", "<@base64-encode>§1§</@base64-encode>");
        assert_eq!(
            attacked(planted, &own, Some("x")),
            planted.replace("c=1", "c=eA==")
        );
        // Without anything from the traffic, every tag is the user's.
        assert_eq!(
            attacked("", "<@ascii-hex-encode>§x§</@ascii-hex-encode>", Some("a")),
            "\\x61"
        );
    }

    /// A name that a position is in, or a marker that a payload completes,
    /// makes no tag either.
    #[test]
    fn a_payload_makes_no_tag_out_of_the_traffic() {
        let planted = "<@nope>x</@ascii-hex-encode>";
        let marked = "<@§nope§>x</@ascii-hex-encode>";
        assert_eq!(
            attacked(planted, marked, Some("ascii-hex-encode")),
            "<@ascii-hex-encode>x</@ascii-hex-encode>"
        );
        // The traffic had the marks too.
        assert_eq!(
            attacked(
                "<@a§1§scii-hex-encode>x</@ascii-hex-encode>",
                "<@a§1§scii-hex-encode>x</@ascii-hex-encode>",
                Some("")
            ),
            "<@ascii-hex-encode>x</@ascii-hex-encode>"
        );
        assert_eq!(
            attacked("", "<§1§>x</@@ascii-hex-encode>", Some("@ascii-hex-encode")),
            "<@ascii-hex-encode>x</@ascii-hex-encode>"
        );
    }

    #[test]
    fn a_scan_of_marked_points_gets_the_traffic_as_it_came() {
        let shared = Shared::in_memory();
        let mut settings = crate::tool_settings::get(&shared);
        settings.intruder_expand_tags = true;
        crate::tool_settings::set(&shared, settings);
        let marked = "/?a=<@ascii-hex-encode>x</@ascii-hex-encode>&b=§1§&c=<@base64-encode>x</@base64-encode>";
        let names = names_in_template("/?a=<@ascii-hex-encode>x</@ascii-hex-encode>&b=1");
        let given = super::super::for_marked_scan(&shared, marked, &names);
        assert_eq!(
            super::super::marked_template(&shared, &given).unwrap(),
            "/?a=<@ascii-hex-encode>x</@ascii-hex-encode>&b=§1§&c=eA=="
        );
    }
}
