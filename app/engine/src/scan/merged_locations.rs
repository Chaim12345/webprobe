//! The locations an issue that stands for many of them names in its text
//! (#2209). The text is what every view, report and tool shows, and what a
//! project keeps, so the list is read back from there.

use std::collections::HashSet;

use webprobe_support::util::html_encode;

/// Burp's sentence on a pervasive issue merged across locations
/// (burp.Zcro.ZZ for MERGE_SINGLE_IDENTIFIER). Such an issue's text ends in it.
pub const MULTIPLE_LOCATIONS: &str =
    "This issue was found in multiple locations under the reported path.";

/// An issue of every page of a large site keeps a text that can be read.
pub const NAMED_AT_MOST: usize = 200;

const OPEN: &str = "<br><br>Locations:<ul>";
const CLOSE: &str = "</ul>";
const MORE: &str = "<li>Other locations, not listed here</li>";

fn item(path: &str) -> String {
    format!("<li>{}</li>", html_encode(path))
}

/// Ends `detail` as the text of an issue found at `paths`.
pub fn name_locations(detail: &mut String, paths: &[String]) {
    detail.push_str(OPEN);
    detail.push_str(CLOSE);
    detail.push_str(MULTIPLE_LOCATIONS);
    for path in paths {
        name_another(detail, path);
    }
}

/// Adds `path` to the locations `detail` names. A text without the list, as
/// older projects have them, stays as it is.
pub fn name_another(detail: &mut String, path: &str) {
    let named = Named::of(detail);
    if !named.lacks(path) {
        return;
    }
    let entry = match named {
        Named::These(items) if items.len() >= NAMED_AT_MOST => MORE.to_string(),
        _ => item(path),
    };
    let end = detail.len() - MULTIPLE_LOCATIONS.len() - CLOSE.len();
    detail.insert_str(end, &entry);
}

/// The locations a text names.
pub enum Named {
    /// No list, or a full one: no location is added.
    Closed,
    /// The list's entries as they are written.
    These(HashSet<String>),
}

impl Named {
    pub fn of(detail: &str) -> Named {
        let list = detail
            .strip_suffix(MULTIPLE_LOCATIONS)
            .and_then(|text| text.strip_suffix(CLOSE))
            .and_then(|text| text.rsplit_once(OPEN));
        match list {
            Some((_, items)) if !items.ends_with(MORE) => {
                Named::These(items.split_inclusive("</li>").map(str::to_string).collect())
            }
            _ => Named::Closed,
        }
    }

    /// Whether `path` is still to be named.
    pub fn lacks(&self, path: &str) -> bool {
        match self {
            Named::Closed => false,
            Named::These(items) => !items.contains(&item(path)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_list_is_closed_with_a_note() {
        let mut detail = String::from("Text<ul><li>a</li></ul>");
        name_locations(&mut detail, &["/a".into(), "/b".into(), "/a".into()]);
        assert_eq!(
            detail,
            format!(
                "Text<ul><li>a</li></ul>{OPEN}<li>/a</li><li>/b</li>{CLOSE}{MULTIPLE_LOCATIONS}"
            )
        );
        for k in 0..NAMED_AT_MOST + 5 {
            name_another(&mut detail, &format!("/p{k}"));
        }
        assert_eq!(detail.matches("<li>/").count(), NAMED_AT_MOST);
        assert_eq!(detail.matches(MORE).count(), 1);
        assert!(detail.ends_with(&format!("{MORE}{CLOSE}{MULTIPLE_LOCATIONS}")));
    }

    #[test]
    fn a_text_of_an_older_project_stays_as_it_is() {
        let old = format!("Text.{MULTIPLE_LOCATIONS}");
        let mut detail = old.clone();
        name_another(&mut detail, "/a");
        assert_eq!(detail, old);
    }
}
