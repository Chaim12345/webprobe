//! Session handling: rules, macros, the cookie jar and browser recovery.
//! Owned as one value of `Shared` (the pattern of `ProxyHistory` and
//! `ScanRun`).

use super::*;

pub struct SessionState {
    /// Session handling rules and their reusable request macros.
    pub rules: Mutex<Vec<SessionRule>>,
    pub macros: Mutex<Vec<Macro>>,
    /// In-browser session recovery prompt ("check session" rules).
    pub browser_recovery: BrowserRecovery,
    /// The session-handling cookie jar (Burp's suite-wide jar): fed by the
    /// responses of the tools it monitors, applied to the requests of the
    /// tools its rule covers.
    pub cookie_jar: Mutex<webprobe_session::cookie_jar::CookieJar>,
    /// What the rules did to each request, while someone looks.
    pub tracer: super::session_trace::Tracer,
}

impl Default for SessionState {
    fn default() -> Self {
        SessionState {
            rules: Mutex::new(Vec::new()),
            macros: Mutex::new(Vec::new()),
            browser_recovery: BrowserRecovery::default(),
            cookie_jar: Mutex::new(webprobe_session::cookie_jar::CookieJar::default()),
            tracer: Default::default(),
        }
    }
}
