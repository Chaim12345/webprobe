//! Requests that only work after a form was sent (#2259): the second step of a
//! checkout, the page behind a question. When such a request is audited the
//! server has long moved on, or the first attack uses the step up, and every
//! attack goes to "start again". The forms that led there are sent again
//! before each of its requests.
//!
//! The crawls note which form led where ([`crate::form_paths`]). A request no
//! form led to costs nothing here.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use webprobe_support::diagnostics::{Field, Level};
use webprobe_support::sync::Mutex;
use webprobe_support::util;

use super::session_watch::sign;
use crate::form_paths::{forms_before, place_of, url_of};
use crate::form_tokens::refused;
use crate::net::{HistEntry, SendContext, Shared};

/// How often one item's forms are sent again before its audit goes on without.
const MOST_REPLAYS: usize = 1000;
/// The most items of an audit whose forms are sent again, and the most that are
/// asked whether they need it.
const MOST_ITEMS: usize = 20;
const MOST_ASKED: usize = 500;
/// After this many requests in a row without their answer no more are sent.
const GIVE_UP: usize = 2;

/// An item that is audited with its steps. Ids of the crawl's items and of the
/// proxy's history are numbered apart: the place tells them from each other.
struct Audited {
    id: u64,
    place: Arc<str>,
    steps: Arc<Steps>,
}

#[derive(Default)]
pub(crate) struct Paths {
    kept: Mutex<Vec<Audited>>,
}

crate::net::tool_slot!(
    /// [`Paths`] as a tool-state slot of `Shared`.
    pub(crate) PathsSlot(Paths)
);

fn slot(shared: &Shared) -> PathsSlot {
    shared.tool_state.get_or_insert()
}

/// The forms sent again before a request, the first one first.
pub(crate) struct Steps {
    steps: Vec<HistEntry>,
    left: AtomicUsize,
    failed: AtomicUsize,
    /// Held from the first step to the answer of the request they are for:
    /// the points of an item are audited side by side.
    turn: Mutex<()>,
}

impl Steps {
    fn new(steps: &[HistEntry]) -> Self {
        Steps {
            steps: steps.to_vec(),
            left: AtomicUsize::new(MOST_REPLAYS),
            failed: AtomicUsize::new(0),
            turn: Mutex::new(()),
        }
    }

    /// Send the steps; false when one was not answered as in the crawl.
    fn send(&self, shared: &Shared, ctx: &SendContext, waits: bool) -> bool {
        self.steps.iter().all(|step| {
            let resp = ask(shared, ctx, step, waits);
            resp.is_some_and(|resp| match &step.resp_raw {
                Some(before) => {
                    let before = webprobe_codec::codec::readable_response(before.to_vec());
                    sign(&resp) == sign(&before)
                }
                None => util::parse_http(&resp).status.starts_with(['2', '3']),
            })
        })
    }

    /// Take the turn of a request sent with `ctx` and send the steps before it.
    /// One that puts the target back goes out after a stop as well.
    pub(crate) fn before(&self, shared: &Shared, ctx: &SendContext) -> impl Drop + '_ {
        let turn = self.turn.lock();
        if !ctx.restores {
            crate::tasks::wait_while_paused(shared);
        }
        self.repeat(shared, ctx, true);
        turn
    }

    /// Send the steps for a request that has its turn, and the host's timing
    /// gate: nothing may wait for a page's request limit there.
    pub(crate) fn again(&self, shared: &Shared, ctx: &SendContext) {
        self.repeat(shared, ctx, false);
    }

    fn repeat(&self, shared: &Shared, ctx: &SendContext, waits: bool) {
        let stopped = || !ctx.restores && shared.scan.run().stop.load(Ordering::SeqCst);
        let left = self.left.load(Ordering::SeqCst);
        if left == 0 || self.failed.load(Ordering::SeqCst) >= GIVE_UP || stopped() {
            return;
        }
        self.left.store(left - 1, Ordering::SeqCst);
        let ctx = &if ctx.restores {
            ctx.clone()
        } else {
            SendContext::capture()
        };
        if self.send(shared, &unaudited(ctx), waits) {
            self.failed.store(0, Ordering::SeqCst);
        } else if stopped() {
            return;
        } else if self.failed.fetch_add(1, Ordering::SeqCst) + 1 == GIVE_UP {
            shared.event(
                Level::Warn,
                "scan.path.stopped",
                "Scanner: the forms that lead to an item no longer work; the rest of its audit goes on without them",
                &[],
            );
        }
        if left == 1 {
            shared.event(
                Level::Warn,
                "scan.path.limit",
                "Scanner: an item took as many repeated forms as one may; the rest of its audit goes on without them",
                &[],
            );
        }
    }
}

/// The steps of the item `e`, while it is audited with them.
pub(crate) fn kept(shared: &Shared, e: &HistEntry) -> Option<Arc<Steps>> {
    let slot = slot(shared);
    let kept = slot.kept.lock();
    let mut of_id = kept.iter().filter(|a| a.id == e.id).peekable();
    of_id.peek()?;
    let place = place_of(e);
    of_id.find(|a| a.place == place).map(|a| a.steps.clone())
}

/// An item is audited with its steps for as long as this lives.
pub(crate) struct Kept(PathsSlot, Arc<Steps>);

impl Drop for Kept {
    fn drop(&mut self) {
        (self.0.kept.lock()).retain(|a| !Arc::ptr_eq(&a.steps, &self.1));
    }
}

/// `ctx` for a request that is not the audit of what the thread works on.
fn unaudited(ctx: &SendContext) -> SendContext {
    SendContext {
        audited: None,
        ..ctx.clone()
    }
}

/// The answer to an item's own request, in the scan's session.
/// It `waits` for a page with a request limit of its own.
fn ask(shared: &Shared, ctx: &SendContext, e: &HistEntry, waits: bool) -> Option<Vec<u8>> {
    let raw = crate::crawl_login::with_session(shared, e.req_raw.to_vec(), &e.host, e.https);
    if waits {
        crate::resource_pool::wait_for_page(shared, ctx, &e.host, e.port, &raw);
    }
    let (up, _) = crate::resource_pool::pooled_timed(shared, ctx, e.https, &e.host, e.port, &raw);
    let resp = up.resp.filter(|r| !r.is_empty())?;
    crate::crawl_login::remember(shared, &e.host, &e.path, &resp);
    Some(webprobe_codec::codec::readable_response(resp))
}

/// What the address of a form, a value sent with it or the name of its button
/// says when sending it many times would cost someone something.
const COSTLY: [&str; 26] = [
    "pay",
    "payment",
    "purchas",
    "buy",
    "charg",
    "transfer",
    "withdraw",
    "donat",
    "refund",
    "send",
    "invit",
    "forgot",
    "recover",
    "unsubscrib",
    "delet",
    "remov",
    "cancel",
    "destroy",
    "reset",
    "revok",
    "deactivat",
    "confirm",
    "publish",
    "approv",
    "finish",
    "complet",
];
/// The same in an address or a value; as a field's name each is harmless.
const COSTLY_BUT_NAMES: [&str; 6] = ["order", "book", "mail", "sms", "contact", "subscrib"];

/// The words of `text`, in lower case: `placeOrder` has two.
fn words(text: &str) -> Vec<String> {
    let mut words = vec![String::new()];
    let mut after_small = false;
    for c in util::url_decode(text).chars() {
        if !c.is_ascii_alphanumeric() || after_small && c.is_ascii_uppercase() {
            words.push(String::new());
        }
        if c.is_ascii_alphanumeric() {
            words.last_mut().unwrap().push(c.to_ascii_lowercase());
        }
        after_small = c.is_ascii_lowercase();
    }
    words
}

fn starts_costly(text: &str, more: &[&str]) -> bool {
    webprobe_crawl::crawl::destructive(text)
        || (words(text).iter())
            // Three letters turn up in any random value.
            .any(|word| {
                (COSTLY.iter().chain(more)).any(|costly| {
                    word.starts_with(costly) || costly.len() > 3 && word.contains(costly)
                })
            })
}

/// Whether `step` may be sent again and again. No where in doubt: the request
/// after it is audited as it is then.
fn may_repeat(scope: &crate::crawl::CrawlScope, step: &HistEntry) -> bool {
    let url = url_of(step);
    let raw = step.req_raw.to_vec();
    let head = util::parse_http(&raw);
    let body = &raw[head.head_len.min(raw.len())..];
    let kind = util::get_header(&head.headers, "Content-Type").unwrap_or_default();
    let is_form = (kind.trim_start().to_ascii_lowercase()).starts_with("application/x-www-form");
    let overrides = |(name, _): &(String, String)| name.to_ascii_lowercase().contains("method-");
    if step.method != "POST" || !(is_form || body.is_empty()) || head.headers.iter().any(overrides)
    {
        return false;
    }
    let body = String::from_utf8_lossy(body);
    let (path, query) = step.path.split_once('?').unwrap_or((&step.path, ""));
    !scope.refuses(&url)
        && !crate::crawl_login::ends_session(&url)
        && !is_costly_address(path)
        && !crate::crawl_register::says_sign_up(&step.path)
        && !(query.split('&').chain(body.split('&'))).any(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            let lower = name.to_ascii_lowercase();
            lower.contains("pass")
                || lower.contains("pwd")
                || starts_costly(name, &[])
                || starts_costly(value, &COSTLY_BUT_NAMES)
        })
}

/// An address runs words together (`/doPayment`, `/makepayment`).
fn is_costly_address(path: &str) -> bool {
    let address = util::url_decode(path).to_ascii_lowercase();
    webprobe_crawl::crawl::destructive(&address)
        || (COSTLY.iter().chain(&COSTLY_BUT_NAMES)).any(|costly| address.contains(costly))
}

fn wanted(shared: &Shared) -> bool {
    let config = crate::scan_config::run_config(shared);
    let config = config.lock();
    config.maintain_session && !config.crawl.fastest()
}

/// Which of the attacked `items` only answer as the crawl saw them after the
/// forms that led to them, by id. Nothing else may be sent to their servers
/// meanwhile: it could be one of those forms.
pub(crate) fn find(
    shared: &Arc<Shared>,
    items: &[(HistEntry, bool)],
    over: impl Fn() -> bool,
) -> HashMap<u64, Arc<Steps>> {
    let mut found = HashMap::new();
    if !wanted(shared) {
        return found;
    }
    let (mut asked, mut silent) = (0, 0);
    for (e, _) in items.iter().filter(|(_, attacked)| *attacked) {
        if silent >= GIVE_UP || over() {
            break;
        }
        let forms = forms_before(shared, e);
        if forms.is_empty() || e.resp_raw.is_none() {
            continue;
        }
        if asked >= MOST_ASKED {
            shared.event(
                Level::Info,
                "scan.path.unasked",
                "Scanner: many items were led to by a form; the rest of them are audited without asking whether they need it",
                &[Field::Count("asked", asked as u64)],
            );
            break;
        }
        asked += 1;
        match try_steps(shared, e, &forms, found.len() < MOST_ITEMS) {
            Ok(steps) => {
                silent = 0;
                if let Some(steps) = steps {
                    shared.event(
                        Level::Info,
                        "scan.path.replayed",
                        "Scanner: an item only answers after the forms that led to it; they are sent again before each of its requests",
                        &[Field::Count("forms", steps.steps.len() as u64)],
                    );
                    found.insert(e.id, Arc::new(steps));
                }
            }
            Err(NoAnswer) => silent += 1,
        }
    }
    found
}

struct NoAnswer;

/// The steps `e` needs, of the `forms` that led to it; none when it does
/// without, when they do not help, or when they `may` not be sent again.
fn try_steps(
    shared: &Arc<Shared>,
    e: &HistEntry,
    forms: &[HistEntry],
    may: bool,
) -> Result<Option<Steps>, NoAnswer> {
    let ctx = unaudited(&SendContext::capture());
    let seen = e.resp_raw.as_ref().map(|r| r.to_vec()).unwrap_or_default();
    let seen = webprobe_codec::codec::readable_response(seen);
    let answer = || {
        crate::tasks::wait_while_paused(shared);
        let stopped = shared.scan.run().stop.load(Ordering::SeqCst);
        (!stopped)
            .then(|| ask(shared, &ctx, e, true))
            .flatten()
            .ok_or(NoAnswer)
    };
    // The first may use up what is left of the crawl's own steps.
    answer()?;
    let without = answer()?;
    // A page that still answers in the same way works without the form: what
    // else differs is a token, a clock, or a message that the form was received.
    let sought = sign(&seen);
    if sign(&without) == sought || sign(&answer()?) == sought {
        return Ok(None);
    }
    let scope = crate::crawl::CrawlScope::of(shared, &url_of(e));
    for count in 1..=forms.len() {
        // Every form of the way must be harmless to send again.
        if !may || !may_repeat(&scope, &forms[count - 1]) {
            break;
        }
        let mut in_order = forms[..count].to_vec();
        in_order.reverse();
        let steps = Steps::new(&in_order);
        if !steps.send(shared, &ctx, true) {
            continue;
        }
        let with = answer()?;
        if sign(&with) != sought || !steps.send(shared, &ctx, true) {
            continue;
        }
        let again = answer()?;
        // They bring back what the crawl saw.
        if sign(&again) == sought
            && refused(&with, &again, &without)
            && !refused(&with, &again, &seen)
        {
            return Ok(Some(steps));
        }
    }
    shared.event(
        Level::Info,
        "scan.path.lost",
        "Scanner: an item no longer answers as it did after the form that led to it, and that form is not sent again or does not help; it is audited as it is",
        &[],
    );
    Ok(None)
}

/// Audit `e` with `steps` while the result lives.
pub(crate) fn keep(shared: &Shared, e: &HistEntry, steps: Arc<Steps>) -> Kept {
    let slot = slot(shared);
    slot.kept.lock().push(Audited {
        id: e.id,
        place: place_of(e),
        steps: steps.clone(),
    });
    Kept(slot, steps)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(method: &str, path: &str, kind: &str, body: &str) -> HistEntry {
        let raw = format!(
            "{method} {path} HTTP/1.1\r\nHost: app.test\r\nContent-Type: {kind}\r\n\r\n{body}"
        );
        HistEntry {
            method: method.into(),
            host: "app.test".into(),
            port: 80,
            path: path.into(),
            req_raw: raw.into_bytes().into(),
            ..Default::default()
        }
    }

    #[test]
    fn only_harmless_forms_are_sent_again() {
        const FORM: &str = "application/x-www-form-urlencoded";
        let shared = Arc::new(Shared::in_memory());
        let scope = crate::crawl::CrawlScope::of(&shared, "http://app.test/");
        let may = |path: &str, body: &str| may_repeat(&scope, &item("POST", path, FORM, body));
        assert!(may(
            "/checkout/address",
            "street=abc&contact=x1&email=a%40b.test"
        ));
        assert!(may("/next", ""));
        for (path, body) in [
            ("/checkout/pay", "a=1"),
            ("/doPayment", "a=1"),
            ("/makepayment", "a=1"),
            ("/placeOrder", "a=1"),
            ("/orders", "a=1"),
            ("/basket/delete", "id=1"),
            ("/logout", ""),
            ("/register", "name=a"),
            ("/profile", "action=delete"),
            ("/profile", "delete=1"),
            ("/profile", "btnPay=Go"),
            ("/profile", "do=Send+now"),
            ("/profile", "do=placeOrder"),
            ("/profile", "do=placeorder"),
            ("/profile", "submitpayment=1"),
            ("/session", "user=a&password=b"),
            ("/step?op=remove", "a=1"),
        ] {
            assert!(!may(path, body), "{path} {body}");
        }
        for (method, kind, body) in [
            ("DELETE", FORM, ""),
            ("PUT", FORM, "a=1"),
            ("POST", "application/json", r#"{"a":"purchase"}"#),
            ("POST", "multipart/form-data; boundary=x", "--x"),
        ] {
            let step = item(method, "/step", kind, body);
            assert!(!may_repeat(&scope, &step), "{method} {kind}");
        }
    }

    #[test]
    fn steps_belong_to_one_item() {
        let shared = Shared::in_memory();
        let of = |path: &str| HistEntry {
            id: 57,
            ..item("POST", path, "", "")
        };
        let first = keep(&shared, &of("/note"), Arc::new(Steps::new(&[])));
        let second = keep(&shared, &of("/note"), Arc::new(Steps::new(&[])));
        // The proxy's history has a number 57 of its own.
        assert!(kept(&shared, &of("/other")).is_none());
        drop(first);
        assert!(kept(&shared, &of("/note")).is_some());
        drop(second);
        assert!(kept(&shared, &of("/note")).is_none());
    }
}
