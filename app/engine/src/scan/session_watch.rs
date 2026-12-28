//! Whether a session the tester supplied (a cookie, a token of a session
//! handling rule) still works. The scan cannot sign in again with one, and an
//! audit without it only sees sign-in pages and then looks complete.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::time::Duration;

use super::audit_queue::folder_and_tail;
use crate::crawl_login::{body_of, has_password_form};
use crate::net::{self, HistEntry, Shared};
use webprobe_support::diagnostics::Level;
use webprobe_support::sync::Mutex;
use webprobe_support::util;

/// How many pages of a server are tried for one that needs the session.
const PAGES_TRIED: usize = 20;

type Origin = (bool, String, u16);

/// What tells a page from a sign-in page or a refusal. The text is left out:
/// it changes by itself, and with what the audit stores.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Sign {
    status: String,
    redirect: String,
    password_form: bool,
    title: Option<String>,
}

pub(crate) fn sign(resp: &[u8]) -> Sign {
    let head = util::parse_http(resp);
    let redirect = util::get_header(&head.headers, "Location").unwrap_or_default();
    let body = body_of(resp);
    Sign {
        status: head.status.to_string(),
        redirect: redirect
            .split(['?', '#'])
            .next()
            .unwrap_or_default()
            .to_string(),
        password_form: has_password_form(&body),
        title: crate::subdomains::title_of(body.as_bytes()),
    }
}

/// The answer to `raw`, a request to `e`'s server, with the scan's session or,
/// not `signed_in`, as written. Cookies the answer sets are not kept: it is
/// asked to learn whether the session still works.
fn ask(shared: &Shared, e: &HistEntry, raw: Vec<u8>, signed_in: bool) -> Option<Vec<u8>> {
    let ctx = net::SendContext::capture();
    // The page may hand out a form's token: it takes its turn like any load.
    let turns = crate::form_tokens::kept(shared, e.https, &e.host, e.port, &raw)
        .map(|form| form.turns.clone())
        .or_else(|| crate::form_tokens::turns_of_look(shared, e.https, &e.host, e.port, &raw));
    let _turn = turns.as_ref().map(|t| t.lock());
    let up = if signed_in {
        crate::resource_pool::pooled_with(shared, &ctx, e.https, &e.host, e.port, &raw)
    } else {
        let bare = ctx.clone().as_written();
        let up = crate::resource_pool::pooled_with(shared, &bare, e.https, &e.host, e.port, &raw);
        // Sent under no tool, and still the scan's traffic.
        net::log_tool_exchange(shared, &ctx, &e.host, e.port, e.https, &raw, &up);
        up
    };
    up.resp.map(webprobe_codec::codec::readable_response)
}

/// A page that needs the session.
struct Page {
    entry: HistEntry,
    signed_in: Sign,
    signed_out: Sign,
}

#[derive(Default)]
pub(super) struct SessionWatch {
    pages: HashMap<Origin, Page>,
    /// Origins whose session has ended. Held during a check, so that the other
    /// workers wait for its answer.
    ended: Mutex<HashSet<Origin>>,
}

impl SessionWatch {
    /// Find a page to watch on each server the scan has a supplied session
    /// for. `whole`: the requests were given whole, with their own session.
    pub(super) fn new(shared: &Shared, items: &[(HistEntry, bool)], whole: bool) -> Self {
        let mut watch = SessionWatch::default();
        let supplied = {
            let config = crate::scan_config::run_config(shared);
            let config = config.lock();
            if !config.maintain_session || config.crawl.fastest() || config.crawl.login.is_some() {
                return watch;
            }
            config.crawl.session_cookies.is_some()
        };
        if crate::crawl_login::registered(shared).is_some() {
            return watch;
        }
        let mut tried: HashMap<Origin, HashSet<(String, String)>> = HashMap::new();
        for (e, _) in items {
            let at = origin(e);
            if watch.pages.contains_key(&at) || !may_need_session(e) {
                continue;
            }
            if !(supplied
                || whole && has_credentials(&e.req_raw)
                || session_from_project(shared, e))
            {
                continue;
            }
            // Pages that differ in a number only are one page.
            let seen = tried.entry(at.clone()).or_default();
            if seen.len() >= PAGES_TRIED || !seen.insert(folder_and_tail(e)) {
                continue;
            }
            if shared.scan.run().stop.load(Ordering::SeqCst) {
                return watch;
            }
            if let Some(page) = needs_session(shared, e) {
                watch.pages.insert(at, page);
            }
        }
        if supplied && watch.pages.is_empty() && !tried.is_empty() {
            shared.event(
                Level::Warn,
                "scan.session.unwatched",
                "Scanner: no page tried answers differently without the given session; the session may not be valid, and the scan cannot tell when it ends",
                &[],
            );
        }
        watch
    }

    /// Whether the session of a server has ended and not come back.
    pub(super) fn has_ended(&self) -> bool {
        !self.ended.lock().is_empty()
    }

    /// After an item: whether the session still works.
    pub(super) fn check(&self, shared: &Shared, e: &HistEntry) {
        let at = origin(e);
        let Some(page) = self.pages.get(&at) else {
            return;
        };
        let mut ended = self.ended.lock();
        if ended.contains(&at) || !page.is_signed_out(shared) {
            return;
        }
        // Once may be a hiccup of the server.
        let run = shared.scan.run();
        if run.stop.sleep(Duration::from_secs(1))
            || run.stop.load(Ordering::SeqCst)
            || !page.is_signed_out(shared)
        {
            return;
        }
        ended.insert(at);
        shared.event(
            Level::Error,
            "scan.session.ended",
            "Scanner: the supplied session has ended; pages that now refuse the scan get passive checks only, so the scan is incomplete",
            &[],
        );
        shared.log(&format!(
            "Scanner: the session for {}:{} has ended; {} answers as it does without one",
            e.host,
            e.port,
            path_of(&page.entry)
        ));
    }

    /// Whether `e` is out of reach because the session has ended. A token
    /// renewed in its rule brings the session back.
    pub(super) fn refuses(&self, shared: &Shared, e: &HistEntry) -> bool {
        let at = origin(e);
        let Some(page) = self.pages.get(&at) else {
            return false;
        };
        let mut ended = self.ended.lock();
        if !ended.contains(&at) {
            return false;
        }
        if page.answer(shared).as_ref() == Some(&page.signed_in) {
            ended.remove(&at);
            shared.event(
                Level::Info,
                "scan.session.back",
                "Scanner: the supplied session works again; the audit goes on",
                &[],
            );
            return false;
        }
        drop(ended);
        let Some(before) = e.resp_raw.as_ref() else {
            return false;
        };
        let before = sign(&webprobe_codec::codec::readable_response(before.to_vec()));
        let Some(now) = ask(shared, e, e.req_raw.to_vec(), true).map(|r| sign(&r)) else {
            return false;
        };
        now != before
            && (now == page.signed_out
                || matches!(now.status.as_str(), "401" | "403")
                || now.password_form && !before.password_form)
    }
}

impl Page {
    fn answer(&self, shared: &Shared) -> Option<Sign> {
        ask(shared, &self.entry, self.entry.req_raw.to_vec(), true).map(|r| sign(&r))
    }

    fn is_signed_out(&self, shared: &Shared) -> bool {
        self.answer(shared).as_ref() == Some(&self.signed_out)
    }
}

/// `e` as a page to watch: it answers one way with the session and another
/// way without it, both times it is asked.
fn needs_session(shared: &Shared, e: &HistEntry) -> Option<Page> {
    let with = || ask(shared, e, e.req_raw.to_vec(), true).map(|r| sign(&r));
    let without = || {
        let raw = util::remove_header(&e.req_raw, "Cookie");
        let raw = util::remove_header(&raw, "Authorization");
        ask(shared, e, raw, false).map(|r| sign(&r))
    };
    let (signed_in, signed_out) = (with()?, without()?);
    let differs = signed_in.status.starts_with('2') && signed_in != signed_out;
    (differs && with()? == signed_in && without()? == signed_out).then(|| Page {
        entry: e.clone(),
        signed_in,
        signed_out,
    })
}

/// A page that was shown, and that asking for again does nothing to.
fn may_need_session(e: &HistEntry) -> bool {
    e.method == "GET"
        && e.status.starts_with('2')
        && !crate::crawl_login::ends_session(&e.path)
        && e.resp_raw.as_ref().is_some_and(|r| {
            let kind = util::get_header(&util::parse_http(r).headers, "Content-Type");
            kind.is_some_and(|k| k.contains("html") || k.contains("json"))
        })
}

fn has_credentials(raw: &[u8]) -> bool {
    let headers = util::parse_http(raw).headers;
    ["Cookie", "Authorization"]
        .iter()
        .any(|name| util::get_header(&headers, name).is_some())
}

/// A session handling rule or the project's cookie jar gives the scan's
/// requests to `e`'s server a session.
fn session_from_project(shared: &Shared, e: &HistEntry) -> bool {
    if crate::net::session_rule_takes(shared, "Scanner", (&e.host, e.port, e.https), &e.req_raw) {
        return true;
    }
    let jar = shared.session.cookie_jar.lock();
    jar.applies_to("Scanner")
        && !jar
            .cookies_for_host(&e.host, e.https, util::now_secs())
            .is_empty()
}

fn path_of(e: &HistEntry) -> &str {
    e.path.split('?').next().unwrap_or_default()
}

fn origin(e: &HistEntry) -> Origin {
    (e.https, e.host.clone(), e.port)
}
