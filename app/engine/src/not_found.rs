//! What a server answers for a name that does not exist, and whether an
//! answer is one of those (content discovery).
//!
//! Many servers never say 404: a single-page app gives its start page for
//! every path without a dot, a PHP site sends every unknown `.php` to the
//! login, Apache refuses every name that begins with `.ht`. So random names
//! are asked for per folder and per kind of name, and an answer is compared
//! with theirs by status, redirect target, length and the words that all of
//! them had.

use std::collections::HashSet;
use std::hash::{DefaultHasher, Hash, Hasher};

/// Ways of saying "not found" kept per kind of name; a server behind a load
/// balancer can have a few.
const MOST_WAYS: usize = 8;
/// Words longer than this are ids and tokens.
const LONGEST_WORD: usize = 20;

/// Whether the status alone says that nothing is there (0: no answer).
pub fn is_absent(status: u16) -> bool {
    matches!(status, 0 | 404)
}

/// One answer, reduced to what is compared.
pub struct Page {
    status: u16,
    location: Option<String>,
    length: usize,
    /// None for an answer to HEAD, which has no body.
    words: Option<HashSet<u64>>,
}

impl Page {
    /// `length` is the body's length, for HEAD the declared one.
    pub fn read(resp: &[u8], status: u16, length: usize, head: bool) -> Self {
        Self {
            status,
            location: location(resp),
            length,
            words: (!head).then(|| words(&text(resp))),
        }
    }
}

fn text(resp: &[u8]) -> String {
    String::from_utf8_lossy(&crate::steady::body_of(resp)).into_owned()
}

fn location(resp: &[u8]) -> Option<String> {
    let head = webprobe_support::util::find_head_end(resp).unwrap_or(resp.len());
    String::from_utf8_lossy(&resp[..head])
        .lines()
        .skip(1)
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            (k.trim().eq_ignore_ascii_case("location")).then(|| v.trim().to_string())
        })
}

fn hash(word: &str) -> u64 {
    let mut h = DefaultHasher::new();
    word.hash(&mut h);
    h.finish()
}

fn pieces(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
}

/// The words of a page. Numbers, ids and tokens change with every answer.
fn words(text: &str) -> HashSet<u64> {
    pieces(text)
        .filter(|w| w.len() <= LONGEST_WORD && !w.bytes().any(|b| b.is_ascii_digit()))
        .map(hash)
        .collect()
}

/// Where a redirect goes: the address without its query, and the names of
/// the query's parameters, which are often a return address or a token.
fn target(location: &str) -> (&str, Vec<&str>) {
    let location = location.split('#').next().unwrap_or("");
    let (address, query) = location.split_once('?').unwrap_or((location, ""));
    let mut names: Vec<&str> = (query.split('&'))
        .map(|p| p.split('=').next().unwrap_or(p))
        .collect();
    names.sort_unstable();
    names.dedup();
    (address, names)
}

/// One way in which the server says "not found".
struct Way {
    status: u16,
    /// Where it redirects to, with [`NAME`] for the name asked for.
    location: Option<String>,
    /// How often the page repeats the name.
    echoes: usize,
    /// Body lengths seen, without the name.
    shortest: usize,
    longest: usize,
    /// Words that every such page had; None when only HEAD was answered.
    always: Option<HashSet<u64>>,
}

/// Stands for the name in a redirect target; no address contains it.
const NAME: &str = "\0";

impl Way {
    fn goes_to_the_same_place(&self, page: &Page, name: &str) -> bool {
        match (&self.location, &page.location) {
            (Some(way), Some(there)) => {
                let (address, names) = target(way);
                let (there, there_names) = target(there);
                names == there_names && address.replace(NAME, name) == there
            }
            (None, None) => true,
            _ => false,
        }
    }

    /// The same but for the text of the page.
    fn resembles(&self, page: &Page, name: &str) -> bool {
        if self.status != page.status || !self.goes_to_the_same_place(page, name) {
            return false;
        }
        if self.location.is_some() {
            return true;
        }
        let echoed = self.echoes * name.len();
        let slack = self.longest / 20 + 16;
        page.length + slack >= self.shortest + echoed
            && page.length <= self.longest + echoed + slack
    }

    fn explains(&self, page: &Page, name: &str) -> bool {
        self.resembles(page, name)
            && match (&self.always, &page.words) {
                (Some(always), Some(words)) if self.location.is_none() => always.is_subset(words),
                _ => true,
            }
    }
}

/// What is known about the answers to one kind of made-up name.
#[derive(Default)]
pub struct NotFound {
    ways: Vec<Way>,
}

impl NotFound {
    /// Take in the answer to `name`, a made-up last path segment.
    pub fn learn(&mut self, page: Page, resp: &[u8], name: &str) {
        if is_absent(page.status) {
            return;
        }
        let echoes = if page.words.is_some() {
            text(resp).matches(name).count()
        } else {
            0
        };
        let length = page.length.saturating_sub(echoes * name.len());
        let own: HashSet<u64> = pieces(name).map(hash).collect();
        let words = page.words.as_ref().map(|w| w - &own);
        let seen = (self.ways.iter_mut())
            .find(|w| w.status == page.status && w.goes_to_the_same_place(&page, name));
        if let Some(way) = seen {
            way.shortest = way.shortest.min(length);
            way.longest = way.longest.max(length);
            way.always = match (way.always.take(), words) {
                (Some(a), Some(b)) => Some(&a & &b),
                (a, b) => a.or(b),
            };
        } else if self.ways.len() < MOST_WAYS {
            self.ways.push(Way {
                status: page.status,
                location: page.location.map(|l| l.replace(name, NAME)),
                echoes,
                shortest: length,
                longest: length,
                always: words,
            });
        }
    }

    /// Whether the server gave anything but 404 to a made-up name.
    pub fn is_empty(&self) -> bool {
        self.ways.is_empty()
    }

    /// Whether `page`, the answer to `name`, is one of these.
    pub fn explains(&self, page: &Page, name: &str) -> bool {
        is_absent(page.status) || self.ways.iter().any(|w| w.explains(page, name))
    }

    /// Whether it could be, by all but the text.
    pub fn resembles(&self, page: &Page, name: &str) -> bool {
        self.ways.iter().any(|w| w.resembles(page, name))
    }
}

/// The last segment of a path, without a folder's slash.
pub fn name_of(path: &str) -> &str {
    let path = path.trim_end_matches('/');
    path.rsplit('/').next().unwrap_or(path)
}

/// Names a server is likely to treat alike.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Kind {
    start: &'static str,
    end: String,
}

impl Kind {
    /// The kind of the last segment of `path`.
    pub fn of(path: &str, is_dir: bool) -> Self {
        let name = name_of(path);
        let start = [".ht", "."].into_iter().find(|s| name.starts_with(s));
        let end = if is_dir {
            "/".into()
        } else {
            let bare = name.trim_end_matches('~');
            let tilde = &name[bare.len()..];
            // The dot of a dot file does not begin an extension.
            let extension = (bare.rsplit_once('.'))
                .filter(|(stem, ext)| {
                    !stem.is_empty()
                        && (1..=10).contains(&ext.len())
                        && ext.bytes().all(|b| b.is_ascii_alphanumeric())
                })
                .map(|(_, ext)| format!(".{ext}"));
            extension.unwrap_or_default() + tilde
        };
        Self {
            start: start.unwrap_or_default(),
            end,
        }
    }

    /// A path of this kind in `folder`, made up from `random`.
    pub fn path(&self, folder: &str, random: &str) -> String {
        format!("{folder}{}{random}{}", self.start, self.end)
    }
}

/// A path's last segment in two parts, to make up names like it.
pub struct Name<'a> {
    folder: &'a str,
    /// Up to the first dot, but for the one of a dot file.
    pub stem: &'a str,
    pub rest: &'a str,
}

impl<'a> Name<'a> {
    pub fn of(path: &'a str) -> Self {
        let last = path.trim_end_matches('/').rfind('/').map_or(0, |i| i + 1);
        let (folder, name) = path.split_at(last);
        let end = (name.char_indices().skip(1))
            .find(|(_, c)| matches!(c, '.' | '~' | '/'))
            .map_or(name.len(), |(i, _)| i);
        let (stem, rest) = name.split_at(end);
        Self { folder, stem, rest }
    }

    /// Where the stem can be cut: not inside a character or its escape.
    pub fn cuts(&self) -> Vec<usize> {
        let b = self.stem.as_bytes();
        (0..=b.len())
            .filter(|&i| {
                self.stem.is_char_boundary(i)
                    && !(i >= 1 && b[i - 1] == b'%')
                    && !(i >= 2 && b[i - 2] == b'%')
            })
            .collect()
    }

    /// The path with `random` in place of the stem from `cut` on.
    pub fn like(&self, cut: usize, random: &str) -> String {
        format!("{}{}{random}{}", self.folder, &self.stem[..cut], self.rest)
    }

    /// The path of the stem's first `cut` bytes alone.
    pub fn beginning(&self, cut: usize, is_dir: bool) -> String {
        let slash = if is_dir { "/" } else { "" };
        format!("{}{}{slash}", self.folder, &self.stem[..cut])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(status: u16, head: &str, body: &str) -> (Page, Vec<u8>) {
        let resp = format!("HTTP/1.1 {status} X\r\n{head}\r\n{body}").into_bytes();
        (Page::read(&resp, status, body.len(), false), resp)
    }

    fn known(samples: &[(&str, u16, &str, &str)]) -> NotFound {
        let mut k = NotFound::default();
        for (name, status, head, body) in samples {
            let (p, resp) = page(*status, head, body);
            k.learn(p, &resp, name);
        }
        k
    }

    #[test]
    fn a_page_in_the_same_layout_is_told_from_the_not_found_page_by_its_words() {
        let layout = "<p>Some footer text that is always here</p>".repeat(100);
        let soft = |name: &str, token: &str| {
            format!("<meta c='{token}'><h1>We could not find {name}</h1>Request 81{layout}")
        };
        let k = known(&[
            ("qwkzjx", 200, "", &soft("qwkzjx", "abzz")),
            ("pplmtrvvu", 200, "", &soft("pplmtrvvu", "ccdq")),
        ]);
        let like = |body: &str, name: &str| k.explains(&page(200, "", body).0, name);
        assert!(like(&soft("about", "zzpo"), "about"));
        // Half of the echo's length alone would exceed the slack.
        let long = "a-long-name-".repeat(60);
        assert!(like(&soft(&long, "zzpo"), &long));
        let real = format!("<meta c='zzpo'><h1>Service status</h1>db is up{layout}");
        assert!(!like(&real, "status"));
        assert!(!like("short", "status"));
        assert!(!k.explains(&page(403, "", &soft("about", "zzpo")).0, "about"));
        assert!(k.explains(&page(404, "", "anything").0, "about"));
    }

    #[test]
    fn a_redirect_is_compared_by_where_it_goes() {
        let to = |l: &str| format!("Location: {l}\r\n");
        let k = known(&[("qwkzjx", 302, &to("/login?next=%2Fqwkzjx"), "")]);
        let like = |l: &str, name: &str| k.explains(&page(302, &to(l), "").0, name);
        assert!(like("/login?next=%2Fabout", "about"));
        assert!(!like("/", "logout"));
        assert!(!like("/login?loggedout=1", "logout"));
        assert!(!like("/admin/", "admin"));
        // A server that adds the slash to everything.
        let k = known(&[("qwkzjx", 301, &to("http://h/qwkzjx/"), "")]);
        assert!(k.explains(&page(301, &to("http://h/about/"), "").0, "about"));
        assert!(!k.explains(&page(301, &to("http://h/other/"), "").0, "about"));
    }

    #[test]
    fn an_answer_to_head_is_compared_by_length() {
        let head = |status, length| Page::read(b"HTTP/1.1 200 X\r\n\r\n", status, length, true);
        let mut k = NotFound::default();
        k.learn(head(200, 1000), b"", "qwkzjx");
        assert!(k.explains(&head(200, 1040), "about"));
        assert!(!k.explains(&head(200, 3000), "about"));
        assert!(!k.explains(&head(403, 1000), "about"));
    }

    #[test]
    fn names_are_sorted_into_kinds() {
        let made = |path: &str, dir: bool| Kind::of(path, dir).path("/f/", "xyz");
        for (path, dir, like) in [
            ("/f/about", false, "/f/xyz"),
            ("/f/about/", true, "/f/xyz/"),
            ("/f/a.php", false, "/f/xyz.php"),
            ("/f/a.php.bak", false, "/f/xyz.bak"),
            ("/f/a.php~", false, "/f/xyz.php~"),
            ("/f/about~", false, "/f/xyz~"),
            ("/f/.env", false, "/f/.xyz"),
            ("/f/.env.old", false, "/f/.xyz.old"),
            ("/f/.git/", true, "/f/.xyz/"),
            ("/f/.htaccess", false, "/f/.htxyz"),
            ("/f/.htaccess.php", false, "/f/.htxyz.php"),
            ("/f/ends.", false, "/f/xyz"),
        ] {
            assert_eq!(made(path, dir), like, "{path}");
        }
    }

    #[test]
    fn names_like_a_name_keep_its_beginning_and_its_ending() {
        let n = Name::of("/f/admin.php.bak");
        assert_eq!(n.like(5, "xyz"), "/f/adminxyz.php.bak");
        assert_eq!(n.like(0, "xyz"), "/f/xyz.php.bak");
        assert_eq!(n.beginning(3, false), "/f/adm");
        assert_eq!(Name::of("/f/admin/").like(5, "xyz"), "/f/adminxyz/");
        assert_eq!(Name::of("/f/admin/").beginning(5, true), "/f/admin/");
        assert_eq!(Name::of("/.env").like(4, "xyz"), "/.envxyz");
        assert_eq!(Name::of("/a%20b").cuts(), [0, 1, 4, 5]);
    }
}
