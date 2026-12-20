//! Proxy interception: the on switch, the held queue and the request and response rules.
//! Owned as one value of `Shared` (the pattern of `ProxyHistory` and
//! `ScanRun`).

use super::*;

pub struct InterceptState {
    pub on: AtomicBool,
    /// Response interception rules (Proxy settings).
    pub response_rules: Mutex<CompiledResponseInterceptRules>,
    pub queue: Mutex<Vec<InterceptItem>>,
    /// Which requests the Intercept tab holds (Burp's request interception
    /// rules table).
    pub rules: Mutex<webprobe_support::intercept_rules::CompiledInterceptRules>,
    /// Held intercept items (requests/responses waiting in the queue).
    pub next_id: AtomicU64,
}

impl Default for InterceptState {
    fn default() -> Self {
        InterceptState {
            on: AtomicBool::new(false), // Burp default: never intercept at startup
            response_rules: Mutex::new(CompiledResponseInterceptRules::default()),
            queue: Mutex::new(Vec::new()),
            rules: Mutex::new(
                webprobe_support::intercept_rules::CompiledInterceptRules::new(
                    webprobe_support::intercept_rules::defaults(),
                ),
            ),
            next_id: AtomicU64::new(1),
        }
    }
}
