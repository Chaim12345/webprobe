//! Signing up where the form is made by scripts (#2219): the page is loaded in
//! the crawl's browser, confined and scoped as the crawl is, filled in as a
//! visitor would and sent with the site's own button.

use super::{Cdp, CrawlScope, Gate, SeenRequest, Tab, contexts_are_apart, eval_json, open_tab};
use crate::crawl_browser::{Engine, Running, Unavailable, hold};
use crate::crawl_login::BrowserStore;
use crate::net::Shared;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;

/// What `STORE` returns: local storage, session storage and the address.
type Held = (Vec<(String, String)>, Vec<(String, String)>, String);

/// The values the forms are filled with.
pub(crate) struct Values<'a> {
    pub username: &'a str,
    pub email: &'a str,
    pub password: &'a str,
}

/// What signing up in the browser leaves.
pub(crate) struct Made {
    /// The requests of the browser, the sign-up and the login among them.
    pub seen: Vec<SeenRequest>,
    pub cookies: Vec<(String, String, String)>,
    pub store: BrowserStore,
    /// Where the login led.
    pub landing: String,
}

/// Why there is no account.
pub(crate) enum NotMade {
    /// No page with a sign-up form, or no browser installed to load one.
    NoForm,
    /// The browser gave no page to look for the form in.
    NoPage(String),
    /// The form was found and filled, and no session came of it.
    Refused(&'static str),
}

/// Links that may lead to a sign-up form or to the login page next to it, the
/// likelier first.
const LINKS: &str = r#"(() => {
  const found = [];
  for (const e of document.querySelectorAll('a[href], [routerlink]')) {
    const route = e.getAttribute('routerlink');
    let href = e.getAttribute('href') || (route ? '#/' + route.replace(/^\//, '') : '');
    if (!href) continue;
    try { href = new URL(href, location.href).href; } catch (_) { continue; }
    const text = [href, e.textContent, e.getAttribute('aria-label')].join(' ').toLowerCase();
    if (/forgot|reset|logout|signout/.test(text)) continue;
    const rank = /regist|sign[ _-]?up|create[ _-]?account|\/join\b/.test(text) ? 0
      : /log[ _-]?in|sign[ _-]?in/.test(text) ? 1 : 2;
    if (rank < 2) found.push([rank, href]);
  }
  found.sort((a, b) => a[0] - b[0]);
  return JSON.stringify(Array.from(new Set(found.map(f => f[1]))).slice(0, 4));
})()"#;

/// The inputs of the form that holds the page's password fields. `KIND` is
/// "signup" or "login"; null when the page has no such form.
const FIND: &str = r#"const seen = e => e.getClientRects().length > 0 && !e.disabled;
  const secrets = Array.from(document.querySelectorAll('input[type=password]')).filter(seen)
    .filter(e => !/old|current/i.test(e.name + ' ' + e.id));
  const box = secrets.length ? (secrets[0].closest('form') || document.body) : null;
  const names = box && Array.from(box.querySelectorAll('input')).filter(seen)
    .some(e => ['text', 'email', 'tel'].includes(e.type));
  const says = /regist|sign[ _-]?up|create[ _-]?account|join/i.test(location.href + ' ' + (box && box.id));
  const fits = names && ('KIND' === 'signup'
    ? secrets.length >= 2 || (secrets.length === 1 && says)
    : secrets.length === 1 && !says);"#;

/// Fill the form as typed input, so that the framework behind it sees it.
const FILL: &str = r#"if (!fits) return JSON.stringify(false);
  const set = (e, v) => {
    const proto = e.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype
      : e.tagName === 'SELECT' ? HTMLSelectElement.prototype : HTMLInputElement.prototype;
    e.focus();
    Object.getOwnPropertyDescriptor(proto, 'value').set.call(e, v);
    for (const t of ['input', 'change', 'blur']) e.dispatchEvent(new Event(t, {bubbles: true}));
  };
  const radios = new Set();
  for (const e of Array.from(box.querySelectorAll('input, textarea, select')).filter(x => !x.disabled)) {
    const label = [e.type, e.name, e.id, e.placeholder, e.getAttribute('aria-label'),
      e.getAttribute('formcontrolname'), e.getAttribute('autocomplete')].join(' ').toLowerCase();
    if (e.type === 'checkbox') { if (!e.checked && !/remember/.test(label)) e.click(); continue; }
    if (e.type === 'radio') { if (!radios.has(e.name)) { radios.add(e.name); e.click(); } continue; }
    if (['hidden', 'submit', 'button', 'file', 'search', 'reset', 'image'].includes(e.type) || !seen(e)) continue;
    if (e.tagName === 'SELECT') {
      const o = Array.from(e.options).find(o => o.value);
      if (o) set(e, o.value);
    } else if (e.type === 'password') set(e, VALUES.password);
    else if (/mail/.test(label)) set(e, VALUES.email);
    else if (/user|login|nick|handle|account/.test(label)) set(e, VALUES.username);
    else if (e.type === 'number') set(e, '1');
    else if (e.type === 'tel') set(e, '5550100');
    else if (e.type === 'date') set(e, '1990-01-01');
    else set(e, 'wptest');
  }
  return JSON.stringify(true);"#;

/// The dropdowns of the form that are not `select` elements, focused one at a
/// time: `AT` counts them.
const FOCUS_CHOICE: &str = r#"if (!fits) return JSON.stringify(false);
  const choices = Array.from(box.querySelectorAll('[role=combobox]')).filter(e => e.tagName !== 'INPUT' && seen(e));
  if (!choices[AT]) return JSON.stringify(false);
  choices[AT].focus();
  return JSON.stringify(true);"#;

/// Press the form's own button, if it has one that is enabled.
const SEND: &str = r#"if (!fits) return JSON.stringify(false);
  const want = 'KIND' === 'signup' ? /regist|sign ?up|create|join|submit/i : /log ?in|sign ?in|submit/i;
  const not = /google|passkey|facebook|github|show|cancel|forgot/i;
  const buttons = Array.from(box.querySelectorAll('button, input[type=submit], input[type=button]')).filter(seen);
  const label = b => [b.textContent, b.value, b.id, b.getAttribute('aria-label')].join(' ');
  const b = buttons.find(b => want.test(label(b)) && !not.test(label(b)) && b.type !== 'reset')
    // Not every engine reports `type` for a button that names none.
    || buttons.find(b => (b.type === 'submit' || (b.tagName === 'BUTTON' && !b.hasAttribute('type'))) && !not.test(label(b)));
  if (!b) return JSON.stringify(false);
  b.click();
  return JSON.stringify(true);"#;

const STORE: &str = r#"(() => JSON.stringify([
  Object.entries(localStorage), Object.entries(sessionStorage), location.href]))()"#;

fn script(part: &str, kind: &str, values: &Values<'_>) -> String {
    let values = serde_json::json!({
        "username": values.username, "email": values.email, "password": values.password,
    });
    let body = format!("{FIND}\n  {part}")
        .replace("KIND", kind)
        .replace("VALUES.", "values.");
    format!("(() => {{\n  const values = {values};\n  {body}\n}})()")
}

fn yes(cdp: &mut Cdp, js: &str) -> bool {
    eval_json::<bool>(cdp, js).unwrap_or(false)
}

fn go(cdp: &mut Cdp, origin: &str, url: &str) -> bool {
    let ok = cdp
        .call("Page.navigate", serde_json::json!({"url": url}))
        .is_ok();
    cdp.settle(3000, true);
    cdp.collect_bodies(origin);
    ok
}

/// Choose the first entry of each scripted dropdown: by the keyboard, which a
/// closed list takes as a choice, else by opening it and clicking.
fn choose(cdp: &mut Cdp, kind: &str, values: &Values<'_>) {
    for at in 0..6 {
        if !yes(
            cdp,
            &script(&FOCUS_CHOICE.replace("AT", &at.to_string()), kind, values),
        ) {
            break;
        }
        for event in ["keyDown", "keyUp"] {
            let _ = cdp.call(
                "Input.dispatchKeyEvent",
                serde_json::json!({
                    "type": event, "key": "ArrowDown", "code": "ArrowDown",
                    "windowsVirtualKeyCode": 40,
                }),
            );
        }
        cdp.settle(500, false);
        let picked = format!(
            r#"(() => {{ const e = document.activeElement;
  if (e && e.textContent.trim()) return JSON.stringify(true);
  if (e) e.click();
  return JSON.stringify(false); }})() /* {at} */"#
        );
        if !yes(cdp, &picked) {
            cdp.settle(700, false);
            yes(
                cdp,
                r#"(() => { const o = document.querySelector('[role=option]');
  if (o) o.click();
  return JSON.stringify(!!o); })()"#,
            );
        }
        cdp.settle(500, false);
    }
}

/// What became of a form that was sent.
enum Sent {
    /// The request that carried the password was answered with 2xx or 3xx.
    Taken,
    Refused,
    /// No such request, or no answer to it, in time.
    Unanswered,
}

/// Fill and send the form of the page shown.
fn submit(cdp: &mut Cdp, origin: &str, kind: &str, values: &Values<'_>) -> Result<Sent, NotMade> {
    if !yes(cdp, &script(FILL, kind, values)) {
        return Err(NotMade::NoForm);
    }
    choose(cdp, kind, values);
    cdp.settle(800, false);
    let first = cdp.seen.len();
    if !yes(cdp, &script(SEND, kind, values)) {
        return Err(NotMade::Refused("the form's button stayed disabled"));
    }
    // A page may take its time before it sends, and a busy machine takes more:
    // a quiet moment is no refusal.
    let give_up = std::time::Instant::now() + ANSWER;
    loop {
        cdp.settle(4000, false);
        cdp.collect_bodies(origin);
        read_sent_bodies(cdp, first);
        let answers: Vec<u64> = (cdp.seen.iter().skip(first))
            .filter(|r| carries(r, values.password))
            .filter_map(|r| r.status)
            .collect();
        if answers.iter().any(|status| (200..400).contains(status)) {
            return Ok(Sent::Taken);
        }
        if !answers.is_empty() {
            return Ok(Sent::Refused);
        }
        if cdp.stopped() || std::time::Instant::now() >= give_up {
            return Ok(Sent::Unanswered);
        }
    }
}

/// Ask for the bodies of the requests from `first` on that the browser sent
/// without telling what was in them.
fn read_sent_bodies(cdp: &mut Cdp, first: usize) {
    let without: Vec<String> = (cdp.seen.iter().skip(first))
        .filter(|r| r.method != "GET" && r.body.is_none())
        .map(|r| r.id.clone())
        .collect();
    for id in without {
        let answer = cdp.call(
            "Network.getRequestPostData",
            serde_json::json!({"requestId": id}),
        );
        let sent = answer
            .ok()
            .and_then(|v| v["postData"].as_str().map(str::to_string));
        if let Some(r) = (cdp.seen.iter_mut().skip(first)).find(|r| r.id == id && r.method != "GET")
        {
            r.body = sent;
        }
    }
}

/// How long the answer to a form that was sent is waited for.
const ANSWER: std::time::Duration = std::time::Duration::from_secs(8);

fn carries(r: &SeenRequest, password: &str) -> bool {
    r.body
        .as_deref()
        .is_some_and(|b| b.contains(password) || b.contains(&password.replace('!', "%21")))
}

/// The page with a form of `kind`: the one shown, or one its links lead to,
/// two links deep.
fn find(
    cdp: &mut Cdp,
    scope: &CrawlScope,
    origin: &str,
    start: &str,
    kind: &str,
    values: &Values<'_>,
) -> Option<String> {
    let mut queue = vec![(start.to_string(), 0)];
    let mut tried = BTreeSet::new();
    let mut at = 0;
    while at < queue.len() && tried.len() < 8 {
        let (url, depth) = queue[at].clone();
        at += 1;
        if !scope.follows(&url) || !tried.insert(url.clone()) || !go(cdp, origin, &url) {
            continue;
        }
        let there = script("return JSON.stringify(!!fits);", kind, values);
        if yes(cdp, &there) {
            return Some(url);
        }
        if depth < 2 {
            let links: Vec<String> = eval_json(cdp, LINKS).unwrap_or_default();
            queue.extend(
                links
                    .into_iter()
                    .filter(|l| super::same_origin(l, origin))
                    .map(|l| (l, depth + 1)),
            );
        }
    }
    None
}

fn in_page(
    cdp: &mut Cdp,
    scope: &CrawlScope,
    origin: &str,
    start_url: &str,
    values: &Values<'_>,
) -> Result<Made, NotMade> {
    let form = find(cdp, scope, origin, start_url, "signup", values).ok_or(NotMade::NoForm)?;
    match submit(cdp, origin, "signup", values)? {
        Sent::Taken => {}
        Sent::Refused => return Err(NotMade::Refused("the sign-up was not accepted")),
        Sent::Unanswered => return Err(NotMade::Refused("no answer to the sign-up was seen")),
    }
    // Log in with the account, where the sign-up did not do that itself.
    if find(cdp, scope, origin, start_url, "login", values).is_some() {
        match submit(cdp, origin, "login", values)? {
            Sent::Taken => {}
            Sent::Refused => {
                return Err(NotMade::Refused("the login with the new account failed"));
            }
            Sent::Unanswered => {
                return Err(NotMade::Refused(
                    "no answer to the login with the new account was seen",
                ));
            }
        }
    } else if !go(cdp, origin, &form) {
        return Err(NotMade::Refused("no page after the sign-up"));
    }
    // The page puts a token away once it has read the answer.
    let give_up = std::time::Instant::now() + ANSWER;
    let (local, session, url, cookies) = loop {
        cdp.settle(1500, false);
        cdp.collect_bodies(origin);
        let (local, session, url): Held =
            eval_json(cdp, STORE).ok_or(NotMade::Refused("the browser gave no storage"))?;
        let cookies: Vec<(String, String, String)> = cdp
            .call(
                "Network.getCookies",
                serde_json::json!({"urls": [format!("{origin}/")]}),
            )
            .ok()
            .and_then(|v| {
                Some(
                    v.get("cookies")?
                        .as_array()?
                        .iter()
                        .filter_map(|c| {
                            let text =
                                |k: &str| c.get(k).and_then(|x| x.as_str()).map(str::to_string);
                            Some((text("name")?, text("value")?, text("path")?))
                        })
                        .collect(),
                )
            })
            .unwrap_or_default();
        if !(cookies.is_empty() && local.is_empty() && session.is_empty()) {
            break (local, session, url, cookies);
        }
        if cdp.stopped() || std::time::Instant::now() >= give_up {
            return Err(NotMade::Refused(
                "signing in left no cookie or stored token",
            ));
        }
    };
    let seen = cdp
        .seen
        .iter()
        .filter(|r| super::same_origin(&r.url, origin))
        .cloned()
        .collect();
    Ok(Made {
        seen,
        cookies,
        store: BrowserStore {
            origin: origin.to_string(),
            local,
            session,
        },
        landing: url,
    })
}

/// Sign up and log in at `start_url`'s site in a browser of the crawl.
pub(crate) fn sign_up(
    shared: &Arc<Shared>,
    start_url: &str,
    values: &Values<'_>,
) -> Result<Made, NotMade> {
    let bin = webprobe_support::paths::chromium().map_err(|_| NotMade::NoForm)?;
    let origin = super::origin_of(start_url).ok_or(NotMade::NoForm)?;
    let held = hold(shared);
    let ask = |browser: &Running| contexts_are_apart(shared, browser);
    let browser = held
        .browser(shared, &bin, &Engine::Chromium, ask)
        .map_err(|why| match why {
            Unavailable::NotShared => NotMade::NoForm,
            Unavailable::Failed(why) => NotMade::NoPage(why.to_string()),
        })?;
    let scope = Arc::new(CrawlScope::of(shared, start_url));
    let confine = crate::crawl_confine::Confine::new(shared, start_url, true, true)
        .map_err(|_| NotMade::NoForm)?
        .with_rules(super::page_rules(shared, start_url));
    std::thread::scope(|threads| {
        threads.spawn(|| confine.serve());
        // The page goes first, so no tunnel it holds keeps the proxy's scope
        // open.
        let made = match open_tab(shared, &browser, confine.port()) {
            Ok(mut tab) => guarded(shared, &mut tab, &scope)
                .and_then(|()| in_page(&mut tab.cdp, &scope, &origin, start_url, values)),
            Err(why) => Err(NotMade::NoPage(why.to_string())),
        };
        confine.stop();
        made
    })
}

/// The page's domains on, and what the scope leaves out held back.
fn guarded(shared: &Arc<Shared>, tab: &mut Tab, scope: &Arc<CrawlScope>) -> Result<(), NotMade> {
    let cdp = &mut tab.cdp;
    cdp.ends_with = Some(shared.clone());
    for domain in ["Page.enable", "Network.enable"] {
        cdp.call(domain, serde_json::json!({}))
            .map_err(|_| NotMade::NoForm)?;
    }
    if scope.holds() {
        cdp.gate = Some(Gate {
            scope: scope.clone(),
            refused: BTreeSet::new(),
        });
        cdp.call(
            "Fetch.enable",
            serde_json::json!({"patterns": [{"urlPattern": "*"}]}),
        )
        .map_err(|_| NotMade::NoForm)?;
    }
    if shared.scan.run().stop.load(Ordering::SeqCst) {
        return Err(NotMade::NoForm);
    }
    Ok(())
}
