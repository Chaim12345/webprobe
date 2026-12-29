//! Insecure direct object reference on HTML pages with a numeric id: part of
//! [`InsecureDirectObjectReference`].
//!
//! A page alone does not say whose it is: a catalogue, a forum and the next
//! page of a list have neighbours too. So all of this has to hold:
//!
//! - the application only ever links to this one id, never to a neighbour,
//! - the neighbour's page has the same elements and other text, and one of
//!   the texts that changed is the session user's own name, known because it
//!   stands alone on another page (a menu, a profile field),
//! - a made-up id gives no such page, nor does the request signed out.

use super::idor_checks::{IDOR_ISSUE, IdSpot, anonymous, id_spots, with_id};
use super::*;
use regex::Regex;
use std::collections::{BTreeSet, HashSet};
use std::sync::LazyLock;

/// Newest recorded pages of the host that are read, and the largest page.
const MAX_READ: usize = 500;
const MAX_BODY: usize = 512 * 1024;

static HIDDEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?is)<!--.*?-->|<script\b.*?</script\s*>|<style\b.*?</style\s*>").unwrap()
});
static TAG: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?s)<(/?[a-zA-Z][\w-]*)(?:[^>"']|"[^"]*"|'[^']*')*>"#).unwrap());
static LINK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)\b(?:href|action)\s*=\s*["']([^"'#]*)"#).unwrap());
static VALUE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)\bvalue\s*=\s*["']([^"']{2,100})["']"#).unwrap());

/// The markup of a successful HTML answer.
fn html(resp: &[u8]) -> Option<String> {
    let p = util::parse_http(resp);
    let kind = util::get_header(&p.headers, "Content-Type")?;
    let body = &resp[p.head_len.min(resp.len())..];
    let ok = p.status.trim().starts_with('2')
        && kind.to_ascii_lowercase().contains("html")
        && body.len() <= MAX_BODY;
    ok.then(|| {
        HIDDEN
            .replace_all(&String::from_utf8_lossy(body), "")
            .into_owned()
    })
}

/// A page's elements in order, and its texts.
#[derive(PartialEq)]
struct Page {
    tags: Vec<String>,
    texts: Vec<String>,
}

fn page(markup: &str) -> Page {
    let (mut tags, mut texts, mut at) = (Vec::new(), Vec::new(), 0);
    let mut text = |t: &str| {
        let t = util::html_decode(t);
        let t = t.split_whitespace().collect::<Vec<_>>().join(" ");
        if !t.is_empty() {
            texts.push(t);
        }
    };
    for m in TAG.captures_iter(markup) {
        let (Some(all), Some(name)) = (m.get(0), m.get(1)) else {
            continue;
        };
        text(&markup[at..all.start()]);
        tags.push(name.as_str().to_ascii_lowercase());
        at = all.end();
    }
    text(&markup[at..]);
    Page { tags, texts }
}

fn same_form(a: &Page, b: &Page) -> bool {
    !a.tags.is_empty() && a.tags == b.tags && a.texts.len() == b.texts.len()
}

/// The id at `spot` of a link, when the link is `target` but for the id.
fn id_in(link: &str, target: &str, spot: &IdSpot) -> Option<u64> {
    let digits = |s: &str| (!s.is_empty() && s.len() <= 12).then(|| s.parse::<u64>().ok())?;
    let split = |t: &str| {
        let (path, query) = t.split_once('?').unwrap_or((t, ""));
        (path.to_string(), query.to_string())
    };
    let ((path, query), (own, _)) = (split(link), split(target));
    match spot {
        IdSpot::Path(i) => {
            let (a, b): (Vec<_>, Vec<_>) = (path.split('/').collect(), own.split('/').collect());
            let same = a.len() == b.len()
                && (a.iter().zip(&b).enumerate()).all(|(n, (x, y))| n == *i || x == y);
            digits(a.get(*i).filter(|_| same)?)
        }
        IdSpot::Query(name) => {
            let value = (query.split('&')).find_map(|p| p.strip_prefix(name)?.strip_prefix('='));
            digits(value.filter(|_| path == own)?)
        }
        IdSpot::Cookie(_) => None,
    }
}

/// What the recorded pages of the host say: the ids they link to, and what
/// stands alone on each, as a text or in a form field.
struct Recorded {
    ids: BTreeSet<u64>,
    alone: Vec<HashSet<String>>,
}

fn recorded(cx: &ScanCtx, target: &str, spot: &IdSpot) -> Recorded {
    let origin = {
        let scheme = if cx.entry.https { "https" } else { "http" };
        format!("{scheme}://{}", cx.host_hdr)
    };
    let mut out = Recorded {
        ids: BTreeSet::new(),
        alone: Vec::new(),
    };
    for store in [&cx.shared.crawl.items, &cx.shared.history] {
        let mut ids = super::point_checks::ids_after(
            store,
            &mut Default::default(),
            &cx.entry.host,
            cx.entry.port,
        );
        ids.reverse();
        for id in ids.into_iter().take(MAX_READ) {
            let Some(e) = store.entry(id) else { continue };
            if e.https != cx.entry.https {
                continue;
            }
            let itself = id_in(&e.path, target, spot);
            let Some(markup) = e.resp_raw.as_ref().and_then(|r| html(r)) else {
                continue;
            };
            out.ids.extend(itself);
            for m in LINK.captures_iter(&markup) {
                let link = util::html_decode(&m[1]);
                let link = link.strip_prefix(&origin).unwrap_or(&link);
                out.ids.extend(id_in(link, target, spot));
            }
            // The page itself says nothing about who the user is.
            if itself.is_none() {
                let mut alone: HashSet<String> = page(&markup).texts.into_iter().collect();
                alone.extend(
                    VALUE
                        .captures_iter(&markup)
                        .map(|m| util::html_decode(&m[1])),
                );
                out.alone.push(alone);
            }
        }
    }
    out
}

/// What `own` says where `other` says something else, without the words both
/// begin or end with.
fn changed(own: &str, other: &str) -> String {
    let (a, b): (Vec<&str>, Vec<&str>) = (own.split(' ').collect(), other.split(' ').collect());
    let start = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
    let left = a.len().min(b.len()) - start;
    let end = (a.iter().rev().zip(b.iter().rev()))
        .take(left)
        .take_while(|(x, y)| x == y)
        .count();
    a[start..a.len() - end].join(" ")
}

/// A name or an e-mail address: one to four words with letters and no digits
/// alone, each beginning with a capital, or an address.
fn is_name(s: &str) -> bool {
    if s.contains('@') {
        return !s.contains(' ')
            && s.split_once('@')
                .is_some_and(|(a, b)| !a.is_empty() && b.contains('.'));
    }
    let words: Vec<&str> = s.split(' ').collect();
    // One word alone is as likely a status ("Open") as a name.
    (2..=4).contains(&words.len())
        && words.iter().all(|w| {
            w.chars().next().is_some_and(char::is_uppercase)
                && w.chars().count() >= 2
                && w.chars()
                    .all(|c| c.is_alphabetic() || matches!(c, '-' | '\'' | '.'))
        })
}

/// Whether one page of the session has `name` standing alone, whole or word
/// by word (a first and a last name in fields of their own).
fn is_users_own(name: &str, seen: &Recorded) -> bool {
    (seen.alone.iter())
        .any(|page| page.contains(name) || name.split(' ').all(|word| page.contains(word)))
}

/// The user's own name on their page, where the neighbour's has another.
fn own_name(own: &Page, other: &Page, seen: &Recorded) -> Option<(String, String)> {
    if !same_form(own, other) {
        return None;
    }
    (own.texts.iter().zip(&other.texts))
        .filter(|(a, b)| a != b)
        .map(|(a, b)| (changed(a, b), changed(b, a)))
        .find(|(a, b)| is_name(a) && is_name(b) && is_users_own(a, seen) && !is_users_own(b, seen))
}

pub(super) fn run(cx: &ScanCtx) {
    let Some(own) = cx.baseline.resp.as_deref().and_then(html) else {
        return;
    };
    let own = page(&own);
    let target = cx.req.split(' ').nth(1).unwrap_or("/").to_string();
    for (spot, n) in id_spots(&cx.req) {
        if matches!(spot, IdSpot::Cookie(_)) {
            continue;
        }
        let seen = recorded(cx, &target, &spot);
        if seen.ids.len() != 1 || !seen.ids.contains(&n) {
            continue;
        }
        let get = |raw: &str| cx.send(raw.as_bytes());
        for m in [n + 1, n.saturating_sub(1), n + 2] {
            if cx.stopped() {
                return;
            }
            if m == 0 || m == n {
                continue;
            }
            let req = with_id(&cx.req, &spot, m);
            let Some(resp) = get(&req) else { return };
            let Some(other) = html(&resp).map(|h| page(&h)) else {
                continue;
            };
            let Some((mine, theirs)) = own_name(&own, &other, &seen) else {
                continue;
            };
            // Any number gives a page: it does not name an object.
            let fake = get(&with_id(&cx.req, &spot, 987_654_321 + n % 7));
            if fake.is_none_or(|r| html(&r).is_some_and(|h| same_form(&page(&h), &own))) {
                return;
            }
            // As written: a session rule would sign it in again.
            let ctx = crate::net::SendContext::capture().for_session();
            let open = cx.exchange_with(anonymous(&req).as_bytes(), &ctx).resp;
            if open.is_none_or(|r| html(&r).is_some_and(|h| same_form(&page(&h), &own))) {
                return;
            }
            let place = match &spot {
                IdSpot::Query(k) => format!("the <b>{}</b> parameter", util::html_encode(k)),
                _ => "the URL path".to_string(),
            };
            let detail = format!(
                "The id <b>{n}</b> in {place} was changed to <b>{m}</b>. The session was given the same page with the data of <b>{}</b> in place of its own user's, <b>{}</b>. The application links only to the user's own id. A made-up id gave no such page, and without the session's credentials the page was not served. So a user can read what belongs to another one, because nothing checks that the session may see it.",
                util::html_encode(&theirs),
                util::html_encode(&mine),
            );
            let mut i = mk("high", IDOR_ISSUE, &cx.entry, detail);
            i.confidence = "Firm".into();
            cx.report(vec![i.with_evidence(vec![
                ScanEvidence::new(cx.req.as_bytes(), cx.baseline.resp.as_deref()),
                ScanEvidence::new(req.as_bytes(), Some(&resp)),
            ])]);
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    /// An application like NodeGoat, whose user is John Doe with id 2.
    #[derive(Clone, Copy)]
    struct App {
        /// The menu, which every page has.
        menu: &'static str,
        /// The page for an id, `None` when there is none.
        page: fn(u64) -> Option<&'static str>,
        open: bool,
    }

    const APP: App = App {
        menu: r#"<a href="/allocations/2">Allocations</a> <a href="/profile">Profile</a>"#,
        page: |id| match id {
            1 => Some("Node Admin"),
            2 => Some("John Doe"),
            3 => Some("Will Smith"),
            _ => None,
        },
        open: false,
    };

    fn body(app: App, id: u64) -> Option<String> {
        let name = (app.page)(id)?;
        Some(format!(
            "<html><title>Allocations</title>{}<h3>Assets</h3><p>Asset Allocations for {name}</p><p>Stocks: <b>{} %</b></p></html>",
            app.menu,
            id * 7
        ))
    }

    fn answer(status: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    fn reported(app: App, profile: &str) -> usize {
        let shared = crate::net::Shared::in_memory();
        (shared.scan_cfg.extra_checks).store(true, std::sync::atomic::Ordering::SeqCst);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = super::super::tests::lab_serve(listener, move |_, path, raw| {
            if !app.open && !raw.contains("Cookie: s=john") {
                return answer("302 Found", "<p>Sign in</p>");
            }
            let id = path.rsplit('/').next().and_then(|n| n.parse().ok());
            match id.and_then(|id| body(app, id)) {
                Some(page) => answer("200 OK", &page),
                None => answer("500 Error", "<p>No allocations</p>"),
            }
        });
        let own = answer("200 OK", &body(app, 2).unwrap());
        let profile = answer("200 OK", &format!("{}{profile}", app.menu));
        for (id, path, resp) in [(1, "/profile", &profile), (2, "/allocations/2", &own)] {
            shared.history.push(crate::net::HistEntry {
                id,
                method: "GET".into(),
                host: "127.0.0.1".into(),
                port,
                path: path.into(),
                req_raw: format!("GET {path} HTTP/1.1\r\n\r\n").into_bytes().into(),
                resp_raw: Some(resp.clone().into_bytes().into()),
                ..Default::default()
            });
        }
        let mut cx = super::super::timing_gate_tests::ctx(&shared, port);
        cx.entry.path = "/allocations/2".into();
        cx.req = format!(
            "GET /allocations/2 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: s=john\r\n\r\n"
        );
        cx.baseline = Arc::new(Baseline {
            resp: Some(own.clone().into_bytes()),
            raw: own.into_bytes(),
            body: String::new(),
            elapsed_ms: 0,
        });
        let _tool = crate::net::tool_scope("Scanner");
        InsecureDirectObjectReference.run(&cx);
        let issues = shared.issues.lock();
        assert!(issues.iter().all(|i| i.name == IDOR_ISSUE));
        issues.iter().count()
    }

    const PROFILE: &str =
        r#"<input name="firstName" value="John"><input name="lastName" value="Doe">"#;

    #[test]
    fn the_page_of_another_user_is_reported() {
        assert_eq!(reported(APP, PROFILE), 1);
        assert_eq!(reported(APP, "<b>John Doe</b>"), 1);
    }

    #[test]
    fn pages_that_are_nobodys_own_are_not() {
        // A list links to more than one: posts, products, orders of a team.
        let listed = App {
            menu: r#"<a href="/allocations/2">Mine</a> <a href="/allocations/3">Next</a>"#,
            ..APP
        };
        assert_eq!(reported(listed, PROFILE), 0);
        // Nothing says that John Doe is the user.
        assert_eq!(reported(APP, "<p>Written by John Doe and others</p>"), 0);
        // Everybody gets it.
        assert_eq!(reported(App { open: true, ..APP }, PROFILE), 0);
        // Any number has a page.
        let any = App {
            page: |id| Some(if id == 2 { "John Doe" } else { "Will Smith" }),
            ..APP
        };
        assert_eq!(reported(any, PROFILE), 0);
        // The user's own page whatever the id: only the figures change.
        let checked = App {
            page: |id| (id < 10).then_some("John Doe"),
            ..APP
        };
        assert_eq!(reported(checked, PROFILE), 0);
        // A product or a status, not a person.
        let product = App {
            page: |id| match id {
                2 => Some("red shoes"),
                3 => Some("blue shoes"),
                _ => None,
            },
            ..APP
        };
        assert_eq!(reported(product, PROFILE), 0);
    }

    #[test]
    fn a_link_counts_only_with_the_same_shape() {
        let path = IdSpot::Path(2);
        assert_eq!(id_in("/orders/7", "/orders/2", &path), Some(7));
        assert_eq!(id_in("/orders/7/print", "/orders/2", &path), None);
        assert_eq!(id_in("/users/7", "/orders/2", &path), None);
        let query = IdSpot::Query("id".into());
        assert_eq!(id_in("/order?a=1&id=7", "/order?id=2", &query), Some(7));
        assert_eq!(id_in("/order?uid=7", "/order?id=2", &query), None);
    }

    #[test]
    fn only_the_words_that_changed_are_compared() {
        assert_eq!(
            changed("Data for John Doe today", "Data for Will Smith today"),
            "John Doe"
        );
        assert_eq!(changed("a a", "a"), "a");
        assert!(is_name("john@lab.test") && is_name("John Doe"));
        assert!(!is_name("Open") && !is_name("12 %") && !is_name("red shoes"));
    }
}
