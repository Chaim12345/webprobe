// Split from net.rs (L5, issue #35). Bodies unchanged; visibility promoted
// to pub where siblings across the split need access.

use super::*;

/// Literal or regex scope/session pattern match. Invalid regexes never match.
pub fn pattern_matches(pattern: &str, is_regex: bool, text: &str) -> bool {
    if pattern.is_empty() {
        return true;
    }
    if is_regex {
        regex::Regex::new(pattern)
            .map(|re| re.is_match(text))
            .unwrap_or(false)
    } else {
        text.contains(pattern)
    }
}

/// True when the URL is in target scope. The compiled rule set is cloned out
/// of the lock and matched after the guard is released.
pub fn in_scope(shared: &Shared, url: &str) -> bool {
    shared.scope.lock().in_scope(url)
}

/// Match and replace > "Only apply to in-scope items" for the HTTP rules
/// (#939; Burp has it above the HTTP table, off by default). Kept in the
/// tool state, as a shared flag.
#[derive(Clone, Default)]
pub struct MrInScopeOnly(pub std::sync::Arc<std::sync::atomic::AtomicBool>);

pub fn mr_in_scope_only(shared: &Shared) -> bool {
    shared
        .tool_state
        .get_or_insert::<MrInScopeOnly>()
        .0
        .load(std::sync::atomic::Ordering::SeqCst)
}

pub fn set_mr_in_scope_only(shared: &Shared, on: bool) {
    shared
        .tool_state
        .get_or_insert::<MrInScopeOnly>()
        .0
        .store(on, std::sync::atomic::Ordering::SeqCst);
}

/// Whether the HTTP match-and-replace rules apply to this request: always,
/// unless they are limited to the scope and the request is out of it. The
/// response follows its request.
pub fn mr_applies(shared: &Shared, host: &str, port: u16, https: bool, request: &[u8]) -> bool {
    !mr_in_scope_only(shared)
        || in_scope(
            shared,
            &super::send::request_url(host, port, https, request),
        )
}

pub fn append_cookie(raw: &[u8], name: &str, value: &str) -> Vec<u8> {
    let p = util::parse_http(raw);
    if let Some(existing) = util::get_header(&p.headers, "Cookie") {
        let merged = format!("{existing}; {name}={value}");
        webprobe_support::util::replace_or_add_header(raw, "Cookie", &merged)
    } else {
        webprobe_support::util::replace_or_add_header(raw, "Cookie", &format!("{name}={value}"))
    }
}

pub fn latest_cookie(shared: &Shared, name: &str) -> Option<String> {
    let history = shared.history.snapshot();
    for entry in history.iter().rev() {
        let Some(resp) = &entry.resp_raw else {
            continue;
        };
        let p = util::parse_http(resp);
        for (key, set_cookie) in &p.headers {
            if !key.eq_ignore_ascii_case("Set-Cookie") {
                continue;
            }
            let first = set_cookie.split(';').next().unwrap_or("");
            let (cookie_name, cookie_value) = first.split_once('=').unwrap_or(("", ""));
            if cookie_name.trim().eq_ignore_ascii_case(name) {
                return Some(cookie_value.trim().to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod mr_scope_tests {
    use super::*;

    /// #939: off by default the rules apply everywhere; with "Only apply to
    /// in-scope items" they apply to in-scope requests only.
    #[test]
    fn http_rules_follow_the_in_scope_toggle() {
        let shared = Shared::new();
        shared
            .scope
            .lock()
            .push(super::super::scope_rules::ScopeRule {
                enabled: true,
                include: true,
                pattern: "http://app.test".into(),
                is_regex: false,
            });
        let inside = b"GET /a HTTP/1.1\r\nHost: app.test\r\n\r\n";
        let outside = b"GET /a HTTP/1.1\r\nHost: other.test\r\n\r\n";
        assert!(!mr_in_scope_only(&shared), "off by default, as in Burp");
        assert!(mr_applies(&shared, "other.test", 80, false, outside));
        set_mr_in_scope_only(&shared, true);
        assert!(mr_applies(&shared, "app.test", 80, false, inside));
        assert!(!mr_applies(&shared, "other.test", 80, false, outside));
    }
}

/// Proxy > "Response modification rules" (Burp's
/// `proxy.response_modification`), kept in the tool state.
#[derive(Clone, Default)]
pub struct ResponseModSlot(
    pub std::sync::Arc<Mutex<webprobe_analysis::response_mod::ResponseModification>>,
);

pub fn response_modification(
    shared: &Shared,
) -> webprobe_analysis::response_mod::ResponseModification {
    *shared
        .tool_state
        .get_or_insert::<ResponseModSlot>()
        .0
        .lock()
}

pub fn set_response_modification(
    shared: &Shared,
    value: webprobe_analysis::response_mod::ResponseModification,
) {
    *shared
        .tool_state
        .get_or_insert::<ResponseModSlot>()
        .0
        .lock() = value;
}
