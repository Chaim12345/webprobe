//! Fresh hidden values for the forms an audit sends again (#2224): a form
//! guarded by a one-time token refuses every request that repeats it.
//!
//! Each audit item is looked at once. Only when the values its request
//! carries are refused is the form's page asked for before each attack.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use webprobe_crawl::page_forms::{PageForm, page_forms};
use webprobe_session::history::Which;
use webprobe_support::sync::Mutex;
use webprobe_support::util;
use webprobe_variations::fingerprint;

use crate::net::{self, HistEntry, Shared};

/// The hidden fields a page offers, as name and value.
type Hidden = Vec<(String, String)>;

/// An origin's lock: a site may keep only the token it handed out last, so a
/// fetch and its send, and other loads of a form's page, take turns.
type Turns = Arc<Mutex<()>>;

/// A form: HTTPS, host, port, page, target and the cookies it was looked at
/// with, as another session may be handed other values.
type FormKey = (bool, String, u16, String, String, Cookies);

/// How long a look stands: a site can change a value that stayed the same so
/// far, as after another sign-in.
const CURRENT_FOR: Duration = Duration::from_secs(60);

/// The hidden values each form offered when a look found them current.
#[derive(Default)]
struct Looked(HashMap<FormKey, (Instant, Hidden)>);

impl Looked {
    /// Whether every hidden value `raw` sends is one a recent look was offered.
    fn current(&self, key: &FormKey, raw: &[u8], now: Instant) -> bool {
        (self.0.get(key)).is_some_and(|(at, offered)| {
            now.duration_since(*at) < CURRENT_FOR
                && (offered.iter())
                    .all(|(name, now)| value(raw, name).is_none_or(|sent| sent == *now))
        })
    }

    fn note(&mut self, key: FormKey, offered: Hidden, now: Instant) {
        self.0.insert(key, (now, offered));
    }
}

#[derive(Default)]
pub(crate) struct FormTokens {
    forms: Mutex<Vec<Arc<Form>>>,
    turns: Mutex<HashMap<(bool, String, u16), Turns>>,
    looked: Mutex<Looked>,
    /// The pages that hand out a form's values: origin and path.
    pages: Mutex<HashSet<(bool, String, u16, String)>>,
    /// The origins whose forms are being looked at now, once for each look.
    looks: Mutex<Vec<(bool, String, u16)>>,
}

/// A look at a form of an origin goes on for as long as this lives.
struct Looking(FormTokensSlot, (bool, String, u16));

impl Looking {
    fn begin(slot: FormTokensSlot, origin: (bool, String, u16)) -> Self {
        slot.looks.lock().push(origin.clone());
        Self(slot, origin)
    }
}

impl Drop for Looking {
    fn drop(&mut self) {
        let mut looks = self.0.looks.lock();
        if let Some(at) = looks.iter().position(|o| *o == self.1) {
            looks.swap_remove(at);
        }
    }
}

/// The lock a page load takes while a form of its origin is looked at. Any
/// page may hand out a token there, and one handed out in the middle of the
/// look would end the token the look is about to send: the form would then
/// read as one that takes no fresh token either.
pub(crate) fn turns_of_look(
    shared: &Shared,
    https: bool,
    host: &str,
    port: u16,
    raw: &[u8],
) -> Option<Turns> {
    if !raw.starts_with(b"GET ") {
        return None;
    }
    let slot: FormTokensSlot = shared.tool_state.get_or_insert();
    let looked_at =
        (slot.looks.lock().iter()).any(|(s, h, p)| (*s, *p) == (https, port) && h == host);
    if !looked_at {
        return None;
    }
    let turns = slot.turns.lock();
    turns.get(&(https, host.to_string(), port)).cloned()
}

crate::net::tool_slot!(
    /// [`FormTokens`] as a tool-state slot of `Shared`.
    pub(crate) FormTokensSlot(FormTokens)
);

/// A form target and the page that hands out its hidden values.
pub(crate) struct Form {
    https: bool,
    host: String,
    port: u16,
    /// The path the form posts to, without a query.
    target: String,
    origin: String,
    page: String,
    authority: String,
    /// The cookies the item was sent with: one a check has changed or left
    /// out stays so.
    cookies: Cookies,
    /// The hidden fields that go stale, with the values the item was sent
    /// with: a field a check has changed is left as the check wrote it.
    stale: Vec<(String, String)>,
    pub(crate) turns: Turns,
}

type Cookies = Vec<(String, String)>;

/// The name and value pairs of the request's Cookie headers.
fn cookie_pairs(raw: &[u8]) -> Cookies {
    (util::parse_http(raw).headers.iter())
        .filter(|(name, _)| name.eq_ignore_ascii_case("Cookie"))
        .flat_map(|(_, v)| v.split(';'))
        .filter_map(|c| c.trim().split_once('='))
        .map(|(n, v)| (n.to_string(), v.to_string()))
        .collect()
}

/// The form is kept fresh for as long as this lives.
pub(crate) struct Learned {
    slot: FormTokensSlot,
    form: Arc<Form>,
}

impl Drop for Learned {
    fn drop(&mut self) {
        self.slot
            .forms
            .lock()
            .retain(|f| !Arc::ptr_eq(f, &self.form));
    }
}

fn path_only(target: &str) -> &str {
    target.split(['?', '#']).next().unwrap_or(target)
}

/// The path of an absolute URL of `origin`'s host, with its query.
fn path_at<'a>(url: &'a str, authority: &str) -> Option<&'a str> {
    let rest = url.split_once("://")?.1;
    let slash = rest.find('/').unwrap_or(rest.len());
    let (host, path) = rest.split_at(slash);
    let same = host.eq_ignore_ascii_case(authority)
        || host
            .strip_suffix(":80")
            .or_else(|| host.strip_suffix(":443"))
            .is_some_and(|h| h.eq_ignore_ascii_case(authority));
    same.then_some(if path.is_empty() { "/" } else { path })
}

/// Where the value of the body field `name` lies in `raw`, and whether it is
/// urlencoded.
fn value_span(raw: &[u8], name: &str) -> Option<(std::ops::Range<usize>, bool)> {
    let p = util::parse_http(raw);
    let kind = util::get_header(&p.headers, "Content-Type").unwrap_or_default();
    let body = raw.get(p.head_len..)?;
    let lower = kind.to_ascii_lowercase();
    if lower.contains("x-www-form-urlencoded") {
        let mut at = p.head_len;
        for pair in body.split(|b| *b == b'&') {
            let cut = pair.iter().position(|b| *b == b'=');
            if let Some(cut) = cut
                && decoded(&pair[..cut]) == name
            {
                return Some((at + cut + 1..at + pair.len(), true));
            }
            at += pair.len() + 1;
        }
        return None;
    }
    let boundary = kind.split("boundary=").nth(1)?.trim().trim_matches('"');
    let part = format!("name=\"{name}\"");
    let named = p.head_len + util::find_sub(body, part.as_bytes())?;
    let start = named + util::find_sub(&raw[named..], b"\r\n\r\n")? + 4;
    let end = start + util::find_sub(&raw[start..], format!("\r\n--{boundary}").as_bytes())?;
    Some((start..end, false))
}

fn decoded(bytes: &[u8]) -> String {
    util::url_decode(&String::from_utf8_lossy(bytes).replace('+', " "))
}

fn value(raw: &[u8], name: &str) -> Option<String> {
    let (span, encoded) = value_span(raw, name)?;
    let bytes = &raw[span];
    Some(if encoded {
        decoded(bytes)
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    })
}

/// `raw` with the body field `name` set to `to`.
fn with_value(raw: &[u8], name: &str, to: &str) -> Vec<u8> {
    let Some((span, encoded)) = value_span(raw, name) else {
        return raw.to_vec();
    };
    let to = if encoded {
        util::url_encode_key(to)
    } else {
        to.to_string()
    };
    let mut out = raw[..span.start].to_vec();
    out.extend_from_slice(to.as_bytes());
    out.extend_from_slice(&raw[span.end..]);
    util::update_content_length(&out)
}

/// `raw` carrying the cookies `resp` sets, where the request still has the
/// item's own: `base` is what the item was sent with.
fn with_cookies(raw: Vec<u8>, resp: &[u8], base: &Cookies) -> Vec<u8> {
    let p = util::parse_http(resp);
    let sent = cookie_pairs(&raw);
    let mut out = sent.clone();
    for (name, value) in (p.headers.iter())
        .filter(|(name, _)| name.eq_ignore_ascii_case("Set-Cookie"))
        .filter_map(|(_, v)| v.split(';').next()?.trim().split_once('='))
    {
        let own = base.iter().find(|(n, _)| n == name);
        match out.iter_mut().find(|(n, _)| n == name) {
            Some(pair) if own.is_some_and(|(_, v)| *v == pair.1) => pair.1 = value.to_string(),
            None if own.is_none() && sent == *base => {
                out.push((name.to_string(), value.to_string()));
            }
            _ => {}
        }
    }
    if out == sent {
        return raw;
    }
    let head_len = util::parse_http(&raw).head_len;
    let head = String::from_utf8_lossy(&raw[..head_len]).into_owned();
    let lines: Vec<&str> = (head.trim_end().split("\r\n"))
        .filter(|line| {
            (line.split_once(':')).is_none_or(|(name, _)| !name.eq_ignore_ascii_case("cookie"))
        })
        .collect();
    let pairs: Vec<String> = out.iter().map(|(n, v)| format!("{n}={v}")).collect();
    let mut all = format!(
        "{}\r\nCookie: {}\r\n\r\n",
        lines.join("\r\n"),
        pairs.join("; ")
    )
    .into_bytes();
    all.extend_from_slice(&raw[head_len..]);
    all
}

/// Whether the answer to the stale request differs from the answer to a fresh
/// one by more than two fresh ones differ from each other.
pub(crate) fn refused(fresh: &[u8], fresh_again: &[u8], stale: &[u8]) -> bool {
    // Clocks, counters and record numbers aside, do the fresh ones agree?
    let words = |resp: &[u8]| {
        let p = util::parse_http(resp);
        let mut body = resp[p.head_len.min(resp.len())..].to_vec();
        body.retain(|b| !b.is_ascii_digit());
        (p.status, body)
    };
    let said = words(fresh);
    if said == words(fresh_again) {
        return words(stale) != said;
    }
    // Else only what they have in common counts.
    let (a, b, c) = (
        fingerprint(fresh),
        fingerprint(fresh_again),
        fingerprint(stale),
    );
    if (a.iter()).any(|(attr, v)| b.get(attr) == Some(v) && c.get(attr) != Some(v)) {
        return true;
    }
    // A page load that was under way as the look began can have ended the
    // first token: both refusals then read the same, and unlike the last.
    let stale = words(stale);
    said == stale && words(fresh_again) != stale
}

impl Form {
    fn send(&self, shared: &Shared, ctx: &net::SendContext, raw: &[u8]) -> Option<Vec<u8>> {
        if shared
            .scan
            .run()
            .stop
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return None;
        }
        let (up, _) =
            crate::resource_pool::pooled_timed(shared, ctx, self.https, &self.host, self.port, raw);
        let resp = up.resp?;
        let path = util::parse_http(raw).path;
        crate::crawl_login::remember(shared, &self.host, &path, &resp);
        Some(webprobe_codec::codec::readable_response(resp))
    }

    /// Whether the crawl's own copy of the form's page shows that the form
    /// sends no hidden value with `raw`: there is then no token to look for,
    /// and no page to load.
    fn sends_no_hidden_value(&self, shared: &Shared, raw: &[u8]) -> bool {
        let recorded = shared.crawl.items.select(Which::All, |row| {
            row.method() == "GET" && row.path() == self.page
        });
        let Some(resp) = (recorded.iter().rev())
            .filter(|e| (e.https, e.port) == (self.https, self.port))
            .filter(|e| e.host.eq_ignore_ascii_case(&self.host))
            .find_map(|e| e.resp_raw.clone())
        else {
            return false;
        };
        let resp = webprobe_codec::codec::readable_response(resp.to_vec());
        let mut forms = self.forms_of(&resp).peekable();
        forms.peek().is_some()
            && forms.all(|f| {
                (f.spec.fields.iter())
                    .all(|field| field.kind != "hidden" || value(raw, &field.name).is_none())
            })
    }

    /// The forms of the page `resp` that post to this form's target.
    fn forms_of(&self, resp: &[u8]) -> impl Iterator<Item = PageForm> {
        (page_forms(&self.origin, &self.page, resp).into_iter())
            .filter(|f| f.spec.method == "POST")
            .filter(|f| {
                path_at(&f.spec.action, &self.authority)
                    .is_some_and(|p| path_only(p) == self.target)
            })
    }

    /// The form's page, and the hidden values it offers for this target now.
    fn fetch(&self, shared: &Shared) -> Option<(Vec<u8>, Hidden)> {
        let pairs: Vec<String> = (self.cookies.iter())
            .map(|(n, v)| format!("{n}={v}"))
            .collect();
        let cookie = if pairs.is_empty() {
            String::new()
        } else {
            format!("Cookie: {}\r\n", pairs.join("; "))
        };
        let raw = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nAccept: */*\r\nUser-Agent: Mozilla/5.0\r\n{cookie}Connection: close\r\n\r\n",
            self.page, self.authority
        );
        let raw =
            crate::crawl_login::with_session(shared, raw.into_bytes(), &self.host, self.https);
        let resp = self.send(shared, &net::SendContext::capture(), &raw)?;
        let hidden = self
            .forms_of(&resp)
            .flat_map(|f| f.spec.fields)
            .filter(|f| f.kind == "hidden")
            .map(|f| (f.name, f.value))
            .collect();
        Some((resp, hidden))
    }

    /// `raw` with the values `offered` by the page in place of the stale ones.
    fn filled(&self, raw: &[u8], page: &[u8], offered: &[(String, String)]) -> Vec<u8> {
        let mut out = raw.to_vec();
        for (name, sent) in &self.stale {
            if value(&out, name).as_ref() == Some(sent)
                && let Some((_, now)) = offered.iter().find(|(n, _)| n == name)
            {
                out = with_value(&out, name, now);
            }
        }
        with_cookies(out, page, &self.cookies)
    }

    /// `raw` with values fetched for it now.
    pub(crate) fn freshen(&self, shared: &Shared, raw: &[u8]) -> Vec<u8> {
        match self.fetch(shared) {
            Some((page, offered)) => self.filled(raw, &page, &offered),
            None => raw.to_vec(),
        }
    }
}

/// A value this long names its form wherever it is sent.
const OWN_TOKEN: usize = 16;

/// The form whose token `raw` carries, or whose page it loads, when one is
/// being kept fresh.
pub(crate) fn kept(
    shared: &Shared,
    https: bool,
    host: &str,
    port: u16,
    raw: &[u8],
) -> Option<Arc<Form>> {
    let slot: FormTokensSlot = shared.tool_state.get_or_insert();
    let forms = slot.forms.lock();
    if forms.is_empty() {
        return None;
    }
    let path = util::parse_http(raw).path;
    let path = path_only(&path);
    let post = raw.starts_with(b"POST ");
    let origin = |f: &&Arc<Form>| (f.https, f.port) == (https, port) && f.host == host;
    (forms.iter())
        .filter(origin)
        .find(|f| {
            if post {
                // A check on the path still needs the token, where the site
                // asks for it before it looks at the path; only a short value
                // could be another form's by chance.
                (f.cookies.is_empty() || !cookie_pairs(raw).is_empty())
                    && (f.stale.iter()).any(|(n, sent)| {
                        (f.target == path || sent.len() >= OWN_TOKEN)
                            && value(raw, n).as_ref() == Some(sent)
                    })
            } else {
                path_only(&f.page) == path
            }
        })
        .or_else(|| {
            // The page of a form whose own item is done hands out new values
            // too, so it takes turns for as long as another form is kept.
            let page = (https, host.to_string(), port, path.to_string());
            (!post && slot.pages.lock().contains(&page))
                .then(|| forms.iter().find(origin))
                .flatten()
        })
        .cloned()
}

/// Look at an item before its audit (scanner.audit_optimization.
/// maintain_session). A token that only changed is written into the item;
/// one that is refused a second time is kept fresh while the result lives.
pub(crate) fn learn(shared: &Shared, e: &mut HistEntry) -> Option<Learned> {
    {
        let config = crate::scan_config::run_config(shared);
        let config = config.lock();
        if !config.maintain_session || config.crawl.fastest() {
            return None;
        }
    }
    let raw = e.req_raw.to_vec();
    if !raw.starts_with(b"POST ") {
        return None;
    }
    let p = util::parse_http(&raw);
    let authority = util::get_header(&p.headers, "Host")?;
    let referer = util::get_header(&p.headers, "Referer")?;
    let origin = crate::crawl_login::origin_url(e);
    let slot: FormTokensSlot = shared.tool_state.get_or_insert();
    let turns = (slot.turns.lock())
        .entry((e.https, e.host.clone(), e.port))
        .or_default()
        .clone();
    let mut form = Form {
        https: e.https,
        host: e.host.clone(),
        port: e.port,
        target: path_only(&p.path).to_string(),
        origin: origin.trim_end_matches('/').to_string(),
        page: path_at(&referer, &authority)?.to_string(),
        authority,
        cookies: cookie_pairs(&raw),
        stale: Vec::new(),
        turns: turns.clone(),
    };
    if form.sends_no_hidden_value(shared, &raw) {
        return None;
    }
    slot.pages.lock().insert((
        form.https,
        form.host.clone(),
        form.port,
        path_only(&form.page).to_string(),
    ));
    // A form that offered these very values when it was last looked at keeps
    // them: no second page load.
    let key = (
        form.https,
        form.host.clone(),
        form.port,
        form.page.clone(),
        form.target.clone(),
        form.cookies.clone(),
    );
    if slot.looked.lock().current(&key, &raw, Instant::now()) {
        return None;
    }
    let _look = Looking::begin(slot.clone(), (e.https, e.host.clone(), e.port));
    let _turn = turns.lock();
    let (page, offered) = form.fetch(shared)?;
    form.stale = (offered.iter())
        .filter_map(|(name, now)| {
            let sent = value(&raw, name)?;
            (&sent != now).then(|| (name.clone(), sent))
        })
        .collect();
    if form.stale.is_empty() {
        slot.looked.lock().note(key, offered, Instant::now());
        return None;
    }
    // The fresh values first: a refused request can end a token unused.
    let ctx = net::SendContext::capture();
    let current = crate::crawl_login::with_session(shared, raw, &e.host, e.https);
    let first = form.send(shared, &ctx, &form.filled(&current, &page, &offered))?;
    let (page, offered) = form.fetch(shared)?;
    let fresh = form.filled(&current, &page, &offered);
    let second = form.send(shared, &ctx, &fresh)?;
    let stale = form.send(shared, &ctx, &current)?;
    if !refused(&first, &second, &stale) {
        return None;
    }
    // A token of the session stays the same after it was used.
    let (_, after) = form.fetch(shared)?;
    if after == offered {
        e.req_raw = fresh.into();
        return None;
    }
    let form = Arc::new(form);
    slot.forms.lock().push(form.clone());
    Some(Learned { slot, form })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn post(kind: &str, body: &str) -> Vec<u8> {
        format!(
            "POST /save HTTP/1.1\r\nHost: h\r\nCookie: a=1; sid=old\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    #[test]
    fn a_look_at_a_form_stands_for_a_minute_and_for_its_values_only() {
        let key = |sid: &str| {
            let cookies = vec![("sid".to_string(), sid.to_string())];
            (
                false,
                "h".into(),
                80,
                "/note".into(),
                "/save".into(),
                cookies,
            )
        };
        let raw = post("application/x-www-form-urlencoded", "t=v1&note=x");
        let offered = |v: &str| vec![("t".to_string(), v.to_string())];
        let (mut looked, start) = (Looked::default(), Instant::now());
        looked.note(key("a"), offered("v1"), start);
        assert!(looked.current(&key("a"), &raw, start + Duration::from_secs(59)));
        assert!(!looked.current(&key("a"), &raw, start + CURRENT_FOR));
        assert!(!looked.current(&key("b"), &raw, start));
        looked.note(key("a"), offered("v2"), start);
        assert!(!looked.current(&key("a"), &raw, start));
    }

    #[test]
    fn a_base64_value_stays_itself_in_a_urlencoded_body() {
        let raw = post("application/x-www-form-urlencoded", "t=old&note=x");
        let out = with_value(&raw, "t", "a+b/c==");
        assert!(out.ends_with(b"t=a%2bb/c%3d%3d&note=x"));
        assert_eq!(value(&out, "t").as_deref(), Some("a+b/c=="));
    }

    #[test]
    fn a_urlencoded_value_is_replaced_and_the_length_follows() {
        let raw = post("application/x-www-form-urlencoded", "t=a%2bb&note=x");
        assert_eq!(value(&raw, "t").as_deref(), Some("a+b"));
        let out = with_value(&raw, "t", "cc+dd=");
        assert_eq!(value(&out, "t").as_deref(), Some("cc+dd="));
        assert_eq!(value(&out, "note").as_deref(), Some("x"));
        let text = String::from_utf8(out).unwrap();
        let body = text.split_once("\r\n\r\n").unwrap().1;
        assert!(
            text.contains(&format!("Content-Length: {}\r\n", body.len())),
            "{text}"
        );
    }

    #[test]
    fn a_multipart_value_is_replaced() {
        let body = "--B\r\nContent-Disposition: form-data; name=\"t\"\r\n\r\nold\r\n--B--\r\n";
        let raw = post("multipart/form-data; boundary=B", body);
        assert_eq!(value(&raw, "t").as_deref(), Some("old"));
        assert_eq!(
            value(&with_value(&raw, "t", "newer"), "t").as_deref(),
            Some("newer")
        );
    }

    #[test]
    fn cookies_the_page_sets_replace_those_of_the_same_name() {
        let raw = post("text/plain", "x");
        let page = b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=new; Path=/\r\n\r\n";
        let base = cookie_pairs(&raw);
        let text = String::from_utf8(with_cookies(raw.clone(), page, &base)).unwrap();
        assert!(text.contains("\r\nCookie: a=1; sid=new\r\n"), "{text}");
        assert!(text.ends_with("\r\n\r\nx"), "{text}");
    }

    #[test]
    fn a_cookie_a_check_changed_or_left_out_stays_so() {
        let page = b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=new\r\n\r\n";
        let base = cookie_pairs(&post("text/plain", "x"));
        for sent in ["Cookie: a=1; sid=payload\r\n", "Cookie: a=1\r\n", ""] {
            let raw = format!("POST / HTTP/1.1\r\nHost: h\r\n{sent}\r\n").into_bytes();
            assert_eq!(with_cookies(raw.clone(), page, &base), raw, "{sent}");
        }
    }

    #[test]
    fn an_answer_that_only_varies_is_not_a_refusal() {
        let answer = |status: &str, body: &str| {
            format!("HTTP/1.1 {status}\r\nContent-Type: text/html\r\n\r\n{body}").into_bytes()
        };
        let saved = |n: u32| answer("200 OK", &format!("<p>saved</p><small>{n}</small>"));
        assert!(!refused(&saved(1), &saved(22), &saved(333)));
        assert!(refused(
            &saved(1),
            &saved(22),
            &answer("403 Forbidden", "stale form")
        ));
        // The first fresh token was lost to another page load.
        let stale = || answer("403 Forbidden", "stale form");
        assert!(refused(&stale(), &saved(22), &stale()));
        assert!(!refused(&stale(), &stale(), &stale()));
        // The same page but for a word, beside the counter.
        let invalid = answer("200 OK", "<p>stale</p><small>4444</small>");
        assert!(refused(&saved(1), &saved(22), &invalid));
        // Replies that vary by more than numbers.
        let id = |id: &str| answer("200 OK", &format!("<p>saved as {id}</p>"));
        assert!(!refused(&id("ab"), &id("cde"), &id("fghi")));
        assert!(refused(
            &id("ab"),
            &id("cde"),
            &answer("403 Forbidden", "stale")
        ));
    }

    #[test]
    fn only_the_hosts_own_pages_are_fetched() {
        assert_eq!(path_at("http://h:8/a?b", "h:8"), Some("/a?b"));
        assert_eq!(path_at("https://h:443", "h"), Some("/"));
        assert_eq!(path_at("http://other/a", "h"), None);
    }
}
