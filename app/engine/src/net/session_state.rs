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
    /// Per check: how many requests an earlier valid one still vouches for.
    unchecked: Mutex<std::collections::HashMap<CheckKey, u32>>,
}

/// What a check is, not where it stands in the list: an import makes several
/// rules of one name, and an edited check starts again.
type CheckKey = (String, String, String, bool);

fn check_key(rule: &SessionRule) -> CheckKey {
    (
        rule.name.clone(),
        rule.check_how.by_macro.clone(),
        rule.check.clone(),
        rule.check_invalid_on_match,
    )
}

impl SessionState {
    /// Whether this request needs no check of `rule`'s session, because one
    /// shortly before found it valid. Counts the request.
    pub(super) fn vouched_for(&self, rule: &SessionRule) -> bool {
        let most = rule.check_how.every.saturating_sub(1);
        if most == 0 {
            return false;
        }
        match self.unchecked.lock().get_mut(&check_key(rule)) {
            Some(left) if *left > 0 => {
                // A lowered count takes effect at once.
                *left = (*left).min(most) - 1;
                true
            }
            _ => false,
        }
    }

    /// What a check of `rule` found: only a session seen valid is trusted
    /// for later requests.
    pub(super) fn checked(&self, rule: &SessionRule, valid: bool) {
        let most = rule.check_how.every.saturating_sub(1);
        let left = if valid { most } else { 0 };
        self.unchecked.lock().insert(check_key(rule), left);
    }

    /// Start every check again, for a new set of rules.
    pub fn forget_checks(&self) {
        self.unchecked.lock().clear();
    }
}

impl Default for SessionState {
    fn default() -> Self {
        SessionState {
            rules: Mutex::new(Vec::new()),
            macros: Mutex::new(Vec::new()),
            browser_recovery: BrowserRecovery::default(),
            cookie_jar: Mutex::new(webprobe_session::cookie_jar::CookieJar::default()),
            tracer: Default::default(),
            unchecked: Default::default(),
        }
    }
}
