//! Intruder's predefined payload lists (Burp's "Add from list..." menu).
//! The built-in lists are WebProbe's own, compiled into the binary (source
//! and licence: `support/data/payload_lists/README.md`), under the names
//! Burp's menu shows, so they are there on a machine with nothing else
//! installed. A directory of the user's own `*.pay` lists ("Load custom
//! lists from directory") adds its lists, and a list there with a built-in
//! list's name takes its place.

use std::collections::HashSet;
use std::fmt;
use std::path::PathBuf;

/// One piece of a built-in list.
#[derive(Clone, Copy)]
enum Part {
    /// A data file, one entry per line.
    File(&'static str),
    /// Every character of an inclusive range.
    Chars(char, char),
    /// The words of `words.txt` whose length is in an inclusive range.
    Words(usize, usize),
}

macro_rules! data {
    ($name:literal) => {
        Part::File(include_str!(concat!(
            "../data/payload_lists/",
            $name,
            ".txt"
        )))
    };
}

const WORDS: &str = include_str!("../data/payload_lists/words.txt");

impl Part {
    fn entries(self) -> Box<dyn Iterator<Item = String>> {
        match self {
            Part::File(text) => Box::new(text.lines().map(str::to_string)),
            Part::Chars(from, to) => Box::new((from..=to).map(String::from)),
            Part::Words(min, max) => Box::new(
                WORDS
                    .lines()
                    .filter(move |w| (min..=max).contains(&w.len()))
                    .map(str::to_string),
            ),
        }
    }
}

/// Every built-in list, in menu order.
const BUILT_IN: &[(&str, &[Part])] = &[
    ("Fuzzing - quick", &[data!("fuzzing_quick")]),
    (
        "Fuzzing - full",
        &[
            data!("fuzzing_quick"),
            data!("fuzzing_sql_injection"),
            data!("fuzzing_xss"),
            data!("fuzzing_path_traversal"),
            data!("fuzzing_template_injection"),
            data!("format_strings"),
            data!("fuzzing_json_xml_injection"),
        ],
    ),
    ("Usernames", &[data!("usernames")]),
    ("Passwords", &[data!("passwords")]),
    ("Short words", &[Part::Words(3, 4)]),
    ("a-z", &[Part::Chars('a', 'z')]),
    ("A-Z", &[Part::Chars('A', 'Z')]),
    ("0-9", &[Part::Chars('0', '9')]),
    ("Directories - short", &[data!("directories_short")]),
    (
        "Directories - long",
        &[data!("directories_short"), data!("directories_long_extra")],
    ),
    ("Filenames - short", &[data!("filenames_short")]),
    (
        "Filenames - long",
        &[data!("filenames_short"), data!("filenames_long_extra")],
    ),
    ("Extensions - short", &[data!("extensions_short")]),
    (
        "Extensions - long",
        &[data!("extensions_short"), data!("extensions_long_extra")],
    ),
    ("Format strings", &[data!("format_strings")]),
    (
        "Form field names - short",
        &[data!("form_field_names_short")],
    ),
    (
        "Form field names - long",
        &[
            data!("form_field_names_short"),
            data!("form_field_names_long_extra"),
        ],
    ),
    ("Form field values", &[data!("form_field_values")]),
    (
        "Server-side variable names",
        &[data!("server_side_variable_names")],
    ),
    ("SSRF targets", &[data!("ssrf_targets")]),
    (
        "Fuzzing - JSON_XML injection",
        &[data!("fuzzing_json_xml_injection")],
    ),
    ("Fuzzing - out-of-band", &[data!("fuzzing_out_of_band")]),
    ("Fuzzing - SQL injection", &[data!("fuzzing_sql_injection")]),
    ("Fuzzing - XSS", &[data!("fuzzing_xss")]),
    (
        "Fuzzing - email splitting attacks",
        &[data!("fuzzing_email_splitting")],
    ),
    (
        "Fuzzing - path traversal",
        &[data!("fuzzing_path_traversal")],
    ),
    (
        "Fuzzing - path traversal (single file)",
        &[data!("fuzzing_path_traversal_single_file")],
    ),
    (
        "Fuzzing - template injection",
        &[data!("fuzzing_template_injection")],
    ),
    ("HTTP verbs", &[data!("http_verbs")]),
    ("HTTP headers", &[data!("http_headers")]),
    ("User agents - short", &[data!("user_agents_short")]),
    (
        "User agents - long",
        &[data!("user_agents_short"), data!("user_agents_long_extra")],
    ),
    ("CGI scripts", &[data!("cgi_scripts")]),
    ("Local files - Linux", &[data!("local_files_linux")]),
    ("Local files - Windows", &[data!("local_files_windows")]),
    ("Local files - Java", &[data!("local_files_java")]),
    (
        "IIS files and directories",
        &[data!("iis_files_and_directories")],
    ),
    (
        "Interesting files and directories",
        &[data!("interesting_files_and_directories")],
    ),
    ("3 letter words", &[Part::Words(3, 3)]),
    ("4 letter words", &[Part::Words(4, 4)]),
    ("5 letter words", &[Part::Words(5, 5)]),
    ("6 letter words", &[Part::Words(6, 6)]),
    ("7 letter words", &[Part::Words(7, 7)]),
    ("8 letter words", &[Part::Words(8, 8)]),
    ("9 letter words", &[Part::Words(9, 9)]),
    ("10 letter words", &[Part::Words(10, 10)]),
    ("11 letter words", &[Part::Words(11, 11)]),
    ("12 letter words", &[Part::Words(12, 12)]),
];

/// The names of the built-in lists, in menu order.
pub fn built_in_names() -> impl Iterator<Item = &'static str> {
    BUILT_IN.iter().map(|(name, _)| *name)
}

/// A built-in list's entries, each once, in order. `None` for a name that is
/// not built in.
pub fn built_in(name: &str) -> Option<Vec<String>> {
    let (_, parts) = BUILT_IN.iter().find(|(n, _)| *n == name)?;
    // A "long" list repeats nothing its "short" one already has.
    let mut seen = HashSet::new();
    Some(
        parts
            .iter()
            .flat_map(|p| p.entries())
            .filter(|e| !e.is_empty() && seen.insert(e.clone()))
            .collect(),
    )
}

/// One entry of the "Add from list" menu.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PayloadList {
    /// The menu label; for a custom list, its file name without `.pay`.
    pub name: String,
    /// The custom directory it is read from, or `None` for a built-in list.
    pub custom_dir: Option<PathBuf>,
}

/// Why a list could not be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListError(pub String);

impl fmt::Display for ListError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ListError {}

impl PayloadList {
    /// The list's entries, from where it lives.
    pub fn entries(&self) -> Result<Vec<String>, ListError> {
        match &self.custom_dir {
            Some(dir) => crate::paths::payload_list(dir, &self.name).map_err(ListError),
            None => built_in(&self.name)
                .ok_or_else(|| ListError(format!("not a payload list name: {:?}", self.name))),
        }
    }
}

/// The lists the menu offers: the built-in ones, then those of the user's
/// own directory (`custom`, empty for none). A custom list with a built-in
/// list's name (spaces at either end aside) takes that list's place.
pub fn available(custom: &str) -> Vec<PayloadList> {
    let mut out: Vec<PayloadList> = built_in_names()
        .map(|name| PayloadList {
            name: name.to_string(),
            custom_dir: None,
        })
        .collect();
    let custom = custom.trim();
    if custom.is_empty() {
        return out;
    }
    let dir = PathBuf::from(custom);
    for name in crate::paths::payload_list_names(&dir) {
        let list = PayloadList {
            name,
            custom_dir: Some(dir.clone()),
        };
        match out
            .iter_mut()
            .find(|l| l.custom_dir.is_none() && l.name == list.name.trim())
        {
            Some(slot) => *slot = list,
            None => out.push(list),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("wp-lists-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// The names in Burp's menu, written out so that a dropped list fails.
    const MENU: [&str; 48] = [
        "Fuzzing - quick",
        "Fuzzing - full",
        "Usernames",
        "Passwords",
        "Short words",
        "a-z",
        "A-Z",
        "0-9",
        "Directories - short",
        "Directories - long",
        "Filenames - short",
        "Filenames - long",
        "Extensions - short",
        "Extensions - long",
        "Format strings",
        "Form field names - short",
        "Form field names - long",
        "Form field values",
        "Server-side variable names",
        "SSRF targets",
        "Fuzzing - JSON_XML injection",
        "Fuzzing - out-of-band",
        "Fuzzing - SQL injection",
        "Fuzzing - XSS",
        "Fuzzing - email splitting attacks",
        "Fuzzing - path traversal",
        "Fuzzing - path traversal (single file)",
        "Fuzzing - template injection",
        "HTTP verbs",
        "HTTP headers",
        "User agents - short",
        "User agents - long",
        "CGI scripts",
        "Local files - Linux",
        "Local files - Windows",
        "Local files - Java",
        "IIS files and directories",
        "Interesting files and directories",
        "3 letter words",
        "4 letter words",
        "5 letter words",
        "6 letter words",
        "7 letter words",
        "8 letter words",
        "9 letter words",
        "10 letter words",
        "11 letter words",
        "12 letter words",
    ];

    #[test]
    fn every_list_on_the_menu_has_entries_with_no_blank_and_no_duplicate() {
        let lists = available("");
        let names: Vec<&str> = lists.iter().map(|l| l.name.as_str()).collect();
        assert_eq!(names, MENU);
        for list in lists {
            assert_eq!(list.custom_dir, None, "{}", list.name);
            let entries = list.entries().unwrap();
            assert!(entries.len() >= 10, "{}: {}", list.name, entries.len());
            let mut seen = HashSet::new();
            for e in &entries {
                assert!(!e.trim().is_empty(), "{}: a blank entry", list.name);
                assert!(!e.contains(['\r', '\n']), "{}: {e:?}", list.name);
                assert!(seen.insert(e), "{}: {e:?} twice", list.name);
            }
        }
    }

    #[test]
    fn a_full_or_long_list_holds_its_quick_or_short_one_and_more() {
        for (small, big) in [
            ("Fuzzing - quick", "Fuzzing - full"),
            ("Directories - short", "Directories - long"),
            ("Filenames - short", "Filenames - long"),
            ("Extensions - short", "Extensions - long"),
            ("Form field names - short", "Form field names - long"),
            ("User agents - short", "User agents - long"),
        ] {
            let (small_list, big_list) = (built_in(small).unwrap(), built_in(big).unwrap());
            assert!(big_list.len() > small_list.len(), "{big}");
            assert!(small_list.iter().all(|e| big_list.contains(e)), "{big}");
        }
    }

    #[test]
    fn a_custom_directory_adds_its_lists_and_wins_for_a_name_it_shares() {
        let dir = scratch("custom");
        std::fs::write(dir.join("Passwords.pay"), "only-mine\n").unwrap();
        std::fs::write(dir.join("A-Z .pay"), "Q\n").unwrap();
        std::fs::write(dir.join("zz-extra.pay"), "x\ny\n").unwrap();
        let lists = available(&dir.to_string_lossy());
        assert_eq!(lists.len(), MENU.len() + 1);
        let entries = |name: &str| {
            let list = lists.iter().find(|l| l.name == name).unwrap();
            assert_eq!(list.custom_dir.as_deref(), Some(dir.as_path()), "{name}");
            list.entries().unwrap()
        };
        assert_eq!(entries("Passwords"), ["only-mine"]);
        assert_eq!(entries("A-Z "), ["Q"]);
        assert_eq!(entries("zz-extra"), ["x", "y"]);
        assert!(!lists.iter().any(|l| l.name == "A-Z"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The built-in lists need nothing on disk: this module asks the
    /// resource lookup for no Burp directory.
    #[test]
    fn the_lists_read_no_burp_install() {
        let source = include_str!("payload_lists.rs");
        let code = source.split("#[cfg(test)]").next().unwrap();
        for lookup in ["payload_strings", "burp_resource", "Lookup", "env::var"] {
            assert!(!code.contains(lookup), "{lookup}");
        }
    }
}
