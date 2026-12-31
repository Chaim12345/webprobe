//! Burp's "attempt to self register a user" (#2219): a scan with no login and
//! no session cookies makes an account where a site has a sign-up form, so
//! the crawl and the audit reach what only a signed-in visitor sees.

use std::collections::{BTreeSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use rand::Rng;
use webprobe_crawl::page_forms::{PageForm, page_forms};
use webprobe_support::diagnostics::Level;
use webprobe_support::util;

use crate::crawl::CrawlScope;
use crate::crawl::sign_up::{self as scripted, NotMade, Values};
use crate::crawl_login::{self, LoginCredentials};
use crate::net::{self, HistEntry, Shared};

/// What a sign-up that worked leaves for the scan.
pub(crate) struct SignUp {
    /// The pages fetched and the form sent before there was a session: the
    /// signed-in crawl may never be shown them.
    pub pages: Vec<HistEntry>,
    /// Where signing up or in led.
    pub landing: Option<String>,
}

const SIGN_UP_WORDS: [&str; 8] = [
    "register",
    "registration",
    "signup",
    "sign-up",
    "sign_up",
    "createaccount",
    "create-account",
    "/join",
];
/// How many pages of a site are looked at for its sign-up form.
const MAX_PAGES: usize = 8;
const MAX_REDIRECTS: usize = 3;

struct Site<'a> {
    shared: &'a Arc<Shared>,
    https: bool,
    origin: String,
    authority: String,
    scope: CrawlScope,
    pages: Vec<HistEntry>,
}

impl Site<'_> {
    fn path_of(&self, base: &str, target: &str) -> Option<String> {
        if util::is_absolute_url(target) && !crate::crawl::same_origin(target, &self.origin) {
            return None;
        }
        let path = crawl_login::resolve(base, target);
        let path = path.split('#').next().unwrap_or("/").to_string();
        self.scope
            .follows(&format!("{}{path}", self.origin))
            .then_some(path)
    }

    fn send(&mut self, raw: &[u8]) -> Option<HistEntry> {
        let e = crate::crawl::fetch_operation(self.shared, self.https, raw).ok()?;
        e.resp_raw.as_ref()?;
        self.pages.push(e.clone());
        Some(e)
    }

    fn get(&mut self, path: &str) -> Option<HistEntry> {
        let raw = format!(
            "GET {path} HTTP/1.1\r\nHost: {}\r\nAccept: */*\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n",
            self.authority
        );
        self.send(raw.as_bytes())
    }

    /// Where `e`'s answer redirects to, on this site and in scope.
    fn redirect(&self, e: &HistEntry) -> Option<String> {
        let p = util::parse_http(e.resp_raw.as_ref()?);
        let to = util::get_header(&p.headers, "Location").filter(|_| p.status.starts_with('3'))?;
        self.path_of(&e.path, &to)
    }

    fn stopped(&self) -> bool {
        self.shared
            .scan
            .run()
            .stop
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The first sign-up form on the start page, or on a page that links with
    /// sign-up or login words lead to, with the page it is on.
    fn find_form(&mut self, start: &str) -> Option<(String, PageForm)> {
        let mut queue = VecDeque::from([(start.to_string(), 0_u8)]);
        let mut seen = BTreeSet::new();
        while let Some((path, depth)) = queue.pop_front() {
            if seen.len() >= MAX_PAGES || self.stopped() {
                break;
            }
            if !seen.insert(path.clone()) {
                continue;
            }
            let Some(e) = self.get(&path) else { continue };
            if let Some(to) = self.redirect(&e) {
                queue.push_front((to, depth));
                continue;
            }
            let Some(resp) = e.resp_raw.as_ref() else {
                continue;
            };
            if let Some(form) = page_forms(&self.origin, &path, resp)
                .into_iter()
                .find(|f| is_sign_up(&path, f) && self.scope.follows(&f.spec.action))
                .filter(|f| crate::crawl::same_origin(&f.spec.action, &self.origin))
            {
                return Some((path, form));
            }
            if depth < 2 {
                let body = crawl_login::body_of(resp);
                for link in crawl_login::links_with(&body, &SIGN_UP_WORDS).iter().rev() {
                    if let Some(to) = self.path_of(&path, link) {
                        queue.push_front((to, depth + 1));
                    }
                }
                for link in crawl_login::login_links(&body) {
                    if let Some(to) = self.path_of(&path, &link) {
                        queue.push_back((to, depth + 1));
                    }
                }
            }
        }
        None
    }
}

/// Whether an address says that one signs up there.
pub(crate) fn says_sign_up(address: &str) -> bool {
    let address = address.to_ascii_lowercase();
    SIGN_UP_WORDS.iter().any(|w| address.contains(w))
}

/// A form that makes an account: it names someone and sets a password, either
/// twice or on a page or to an address that says it registers. A form that
/// asks for the old password changes one instead.
fn is_sign_up(path: &str, form: &PageForm) -> bool {
    let fields = &form.spec.fields;
    let passwords: Vec<_> = fields.iter().filter(|f| f.kind == "password").collect();
    if passwords.is_empty()
        || passwords.iter().any(|f| {
            let name = f.name.to_ascii_lowercase();
            name.contains("old") || name.contains("current")
        })
    {
        return false;
    }
    let names_someone = fields
        .iter()
        .any(|f| matches!(f.kind.as_str(), "text" | "email" | "tel"));
    let says = says_sign_up(path) || says_sign_up(&form.spec.action);
    names_someone && (passwords.len() >= 2 || says)
}

/// An account that stands for no one. The values are short, as sign-up forms
/// often cap them at twenty characters.
struct Account {
    username: String,
    email: String,
    password: String,
}

impl Account {
    fn new() -> Self {
        let mut rng = rand::thread_rng();
        let mut tag = || format!("{:010x}", rng.r#gen::<u64>() & 0xff_ffff_ffff);
        let (name, secret) = (tag(), tag());
        Self {
            username: format!("wp{name}"),
            email: format!("wp{}@example.com", &name[..6]),
            password: format!("Wp!{secret}9a"),
        }
    }

    /// Put the account in `form`'s fields; returns what names it there.
    fn fill(&self, form: &mut PageForm) -> String {
        let mut named = false;
        let mut mailed = false;
        for field in &mut form.spec.fields {
            let name = field.name.to_ascii_lowercase();
            match field.kind.as_str() {
                "password" => field.value = self.password.clone(),
                "email" => {
                    field.value = self.email.clone();
                    mailed = true;
                }
                "text" if name.contains("mail") => {
                    field.value = self.email.clone();
                    mailed = true;
                }
                "text"
                    if ["user", "login", "uid", "account", "nick", "handle"]
                        .iter()
                        .any(|w| name.contains(w)) =>
                {
                    field.value = self.username.clone();
                    named = true;
                }
                _ => {}
            }
        }
        if !named
            && !mailed
            && let Some(field) = form.spec.fields.iter_mut().find(|f| f.kind == "text")
        {
            field.value = self.username.clone();
        }
        if mailed && !named {
            self.email.clone()
        } else {
            self.username.clone()
        }
    }
}

/// Whether the login page found on the way asks for an e-mail address.
fn login_asks_for_mail(pages: &[HistEntry]) -> bool {
    let marker = LoginCredentials {
        username: "\u{1}".into(),
        password: String::new(),
    };
    pages.iter().any(|e| {
        let at_login = e.path.to_ascii_lowercase().contains("login")
            || e.path.to_ascii_lowercase().contains("signin");
        at_login
            && e.resp_raw.as_ref().is_some_and(|r| {
                crawl_login::login_form(&crawl_login::body_of(r), &marker).is_some_and(|f| {
                    f.fields
                        .iter()
                        .any(|(n, v)| v == "\u{1}" && n.to_ascii_lowercase().contains("mail"))
                })
            })
    })
}

/// Whether the answer is a page to sign in or up on.
fn asks_for_password(e: &HistEntry) -> bool {
    e.resp_raw
        .as_ref()
        .is_some_and(|r| crawl_login::has_password_form(&crawl_login::body_of(r)))
}

/// Sign up at `start_url`'s site and keep the session for this scan. None,
/// with the scan's session as it was, when there is no sign-up form, the
/// form is refused, or the cookie jar already holds a session for the host.
pub(crate) fn sign_up(shared: &Arc<Shared>, start_url: &str) -> Option<SignUp> {
    let origin = crate::crawl::origin_of(start_url)?;
    let (scheme, authority) = origin.split_once("://")?;
    let https = scheme == "https";
    let (host, port) = net::split_h_p(authority, if https { 443 } else { 80 });
    let request = format!("GET / HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    if net::session_rule_takes(shared, "Scanner", (&host, port, https), request.as_bytes()) {
        shared.event(
            Level::Info,
            "crawl.register.skipped",
            "No sign-up: a session handling rule of the Scanner applies to this host",
            &[],
        );
        return None;
    }
    {
        // A session the tester has, from browsing through the proxy or from
        // a session rule, is not to be replaced.
        let jar = shared.session.cookie_jar.lock();
        if jar.applies_to("Scanner")
            && !jar
                .cookies_for_host(&host, https, util::now_secs())
                .is_empty()
        {
            shared.event(
                Level::Info,
                "crawl.register.skipped",
                "No sign-up: the cookie jar already has cookies for this host",
                &[],
            );
            return None;
        }
    }
    let before = crawl_login::snapshot(shared);
    // Cookies from here on belong to the sign-up, such as the one a CSRF
    // token is bound to.
    crawl_login::open(shared);
    let mut site = Site {
        shared,
        https,
        authority: authority.to_string(),
        scope: CrawlScope::of(shared, start_url),
        origin: origin.clone(),
        pages: Vec::new(),
    };
    let found = site
        .path_of("/", start_url)
        .and_then(|start| site.find_form(&start));
    let account = match found {
        Some((page, form)) => submit(site, start_url, &page, form),
        // A form the page's scripts make is not in what was fetched.
        None => in_browser(shared, start_url, &host),
    };
    if account.is_none() {
        crawl_login::restore(shared, before);
    }
    account
}

/// Sign up where only a browser shows the form.
fn in_browser(shared: &Arc<Shared>, start_url: &str, host: &str) -> Option<SignUp> {
    let crawl = crate::scan_config::run_config(shared).lock().crawl.clone();
    let engine = crawl.engine.to_ascii_lowercase();
    if crawl.fastest() || !matches!(engine.as_str(), "" | "chromium" | "obscura") {
        return None;
    }
    let account = Account::new();
    let values = Values {
        username: &account.username,
        email: &account.email,
        password: &account.password,
    };
    let made = match scripted::sign_up(shared, start_url, &values) {
        Ok(made) => made,
        Err(NotMade::NoForm) => return None,
        Err(NotMade::NoPage(_)) if shared.scan.run().stop.load(Ordering::SeqCst) => return None,
        Err(NotMade::NoPage(why)) => {
            shared.log(&format!("Sign-up at {start_url} was not tried: {why}"));
            shared.event(
                Level::Warn,
                "crawl.register.failed",
                "The browser that looks for a sign-up form did not start; crawling without an account",
                &[],
            );
            return None;
        }
        Err(NotMade::Refused(why)) => {
            shared.log(&format!("Sign-up at {start_url} did not work: {why}"));
            shared.event(
                Level::Warn,
                "crawl.register.failed",
                "The sign-up form was sent but did not give a session; crawling without one",
                &[],
            );
            return None;
        }
    };
    let cookies: Vec<String> = made
        .cookies
        .iter()
        .map(|(name, value, _)| format!("{name}={value}"))
        .collect();
    crawl_login::open(shared);
    crawl_login::seed(shared, host, &cookies.join("; "));
    crawl_login::keep_store(shared, made.store);
    shared.log(&format!(
        "Signed up at {start_url} as {}; delete the account after testing",
        account.email
    ));
    shared.event(
        Level::Info,
        "crawl.register.submitted",
        "Signed up for an account and crawling signed in with it",
        &[],
    );
    // What made the account and signed in is audited too.
    let pages = made
        .seen
        .iter()
        .filter(|r| matches!(r.method.as_str(), "POST" | "PUT"))
        .map(|r| crate::crawl::replay_seen(shared, r))
        .collect();
    Some(SignUp {
        pages,
        landing: Some(made.landing),
    })
}

fn submit(mut site: Site<'_>, start_url: &str, page: &str, mut form: PageForm) -> Option<SignUp> {
    let shared = site.shared;
    let account = Account::new();
    let mut identity = account.fill(&mut form);
    if login_asks_for_mail(&site.pages) {
        identity = account.email.clone();
    }
    let page = format!("{}{page}", site.origin);
    let (_, raw) = form.request(&site.origin, &page)?;
    let sent = site.send(&raw)?;
    let cookies_set = sent
        .resp_raw
        .as_ref()
        .is_some_and(|r| util::get_header(&util::parse_http(r).headers, "Set-Cookie").is_some());
    let redirected = site.redirect(&sent).is_some();
    let mut answer = sent;
    let mut landing = None;
    for _ in 0..MAX_REDIRECTS {
        let Some(to) = site.redirect(&answer) else {
            break;
        };
        landing = Some(format!("{}{to}", site.origin));
        answer = site.get(&to)?;
    }
    // Signed in by the sign-up itself: a new session or a redirect, and no
    // password asked again.
    let signed_up = (redirected || cookies_set)
        && util::parse_http(answer.resp_raw.as_ref()?)
            .status
            .starts_with(['2', '3'])
        && !asks_for_password(&answer);
    let creds = LoginCredentials {
        username: identity,
        password: account.password,
    };
    let login = crawl_login::sign_in(
        shared,
        start_url,
        &creds,
        &crate::scan_config::crawl_agent(shared),
    );
    if !signed_up && !login.accepted {
        shared.event(
            Level::Warn,
            "crawl.register.failed",
            "The sign-up form was sent but did not give a session; crawling without one",
            &[],
        );
        return None;
    }
    // The account stays on the site: say which it is, for whoever cleans up.
    shared.log(&format!(
        "Signed up at {} as {}; delete the account after testing",
        site.origin, creds.username
    ));
    shared.event(
        Level::Info,
        "crawl.register.submitted",
        "Signed up for an account and crawling signed in with it",
        &[],
    );
    crawl_login::keep_account(shared, creds);
    Some(SignUp {
        pages: site.pages,
        landing: login.landing.or(landing),
    })
}
