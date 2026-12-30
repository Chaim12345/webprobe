//! The login at an HTTP upstream proxy: how the password is shown to it, and
//! what is known of the proxies used so far.
//!
//! Basic is the password itself, readable by everyone on the way to the proxy.
//! It is sent when the user chose it, or when the proxy asked for a login and
//! named nothing better. Digest and NTLM prove that the password is known.

use std::collections::BTreeMap;
use std::sync::Arc;

use webprobe_support::digest_auth::{Challenge, challenge_at};
use webprobe_support::sync::Mutex;
use webprobe_support::util;

use crate::config::{ProxyLogin, UpstreamConfig, UpstreamKind};

/// What a proxy has asked for.
#[derive(Default)]
enum Known {
    /// It was not asked yet.
    #[default]
    Nothing,
    NoLogin,
    Basic,
    /// With how many requests have been answered with this challenge.
    Digest(Challenge, u32),
    Ntlm,
}

/// By host, port and user name. Of the process: a proxy asks everyone the same.
type Proxies = BTreeMap<(String, String, String), Arc<Mutex<Known>>>;
static PROXIES: Mutex<Proxies> = Mutex::new(BTreeMap::new());

fn known(config: &UpstreamConfig) -> Arc<Mutex<Known>> {
    let key = (
        config.host.trim().to_ascii_lowercase(),
        config.port.trim().to_string(),
        config.username.clone(),
    );
    Arc::clone(PROXIES.lock().entry(key).or_default())
}

fn has_login(config: &UpstreamConfig) -> bool {
    config.kind == UpstreamKind::Http && !config.username.is_empty()
}

/// Whether a connection to the proxy has to be logged in with NTLM.
pub fn is_ntlm(config: &UpstreamConfig) -> bool {
    has_login(config)
        && match config.login {
            ProxyLogin::Ntlm | ProxyLogin::NtlmV1 => true,
            ProxyLogin::Ask => matches!(*known(config).lock(), Known::Ntlm),
            ProxyLogin::Basic | ProxyLogin::Digest => false,
        }
}

/// The `Proxy-Authorization` for a request to `uri`, as far as the proxy's
/// login is chosen or known. None for NTLM, which logs a connection in.
pub fn value(config: &UpstreamConfig, method: &str, uri: &str) -> Option<String> {
    if !has_login(config) {
        return None;
    }
    let (user, password) = (&config.username, &config.password);
    let basic = || {
        let pair = format!("{user}:{password}");
        Some(format!("Basic {}", util::b64_encode(pair.as_bytes())))
    };
    match config.login {
        ProxyLogin::Basic => basic(),
        ProxyLogin::Ntlm | ProxyLogin::NtlmV1 => None,
        ProxyLogin::Ask | ProxyLogin::Digest => match &mut *known(config).lock() {
            Known::Basic if config.login == ProxyLogin::Ask => basic(),
            Known::Digest(challenge, count) => {
                *count += 1;
                let own = cnonce();
                Some(challenge.authorization(user, password, method, uri, *count, &own))
            }
            _ => None,
        },
    }
}

/// The proxy answered 407 with these `Proxy-Authenticate` values to a request
/// that had the login `sent`. True when it can be sent again: [`value`] or
/// [`is_ntlm`] says now how. False when the login was refused, or when the
/// proxy asks for one that the user did not allow.
pub fn answer(config: &UpstreamConfig, offers: &[String], sent: Option<&str>) -> bool {
    has_login(config) && choose(config, &mut known(config).lock(), offers, sent)
}

fn choose(
    config: &UpstreamConfig,
    known: &mut Known,
    offers: &[String],
    sent: Option<&str>,
) -> bool {
    let offer = |scheme: &str| {
        let mut all = offers.iter();
        all.find_map(|value| challenge_at(value, scheme).map(|at| &value[at..]))
    };
    let was_sent = |scheme: &str| {
        let start = sent.and_then(|value| value.get(..scheme.len()));
        start.is_some_and(|start| start.eq_ignore_ascii_case(scheme))
    };
    if config.login.takes_ntlm() && offer("ntlm").is_some() {
        if config.login.is_ask() {
            *known = Known::Ntlm;
        }
        return !was_sent("ntlm");
    }
    let digest = matches!(config.login, ProxyLogin::Ask | ProxyLogin::Digest);
    if digest && let Some(challenge) = offer("digest").and_then(Challenge::parse) {
        // A nonce that has served runs out; one that is refused at its first
        // use would go on for ever.
        let served = matches!(known, Known::Digest(_, count) if *count > 1);
        if was_sent("digest") && !(challenge.stale && served) {
            return false;
        }
        *known = Known::Digest(challenge, 0);
        return true;
    }
    if config.login.is_ask() && offer("basic").is_some() && !was_sent("basic") {
        *known = Known::Basic;
        return true;
    }
    false
}

/// Forget what the proxy asked for: its login did not work out.
pub fn forget(config: &UpstreamConfig) {
    *known(config).lock() = Known::Nothing;
}

/// Have the proxy say which login it wants, once, before the first plain
/// request goes to it: `ask` gives the `Proxy-Authenticate` values of its
/// answer, or None when it gave none. Those that come at the same time wait for
/// the answer.
pub fn settle(config: &UpstreamConfig, ask: impl FnOnce() -> Option<Vec<String>>) {
    let asks = matches!(config.login, ProxyLogin::Ask | ProxyLogin::Digest);
    if !has_login(config) || !asks {
        return;
    }
    let known = known(config);
    let mut known = known.lock();
    if !matches!(*known, Known::Nothing) {
        return;
    }
    let Some(offers) = ask() else { return };
    if !choose(config, &mut known, &offers, None) {
        *known = Known::NoLogin;
    }
}

/// A value of the client's own for a Digest answer, another one each time.
fn cnonce() -> String {
    use std::hash::{BuildHasher, Hasher};
    let state = std::collections::hash_map::RandomState::new();
    format!("{:016x}", state.build_hasher().finish())
}
