//! Passive-scan state that spans responses (R-04). Burp keeps it in its
//! per-host state (burp.Zf8t.ZDZ, the `ZE` map of burp.Zirr) for the life
//! of the project; here it lives on `Shared::passive` and is cleared when a
//! project is loaded.
//!
//! What it holds: for each host, the paths forms with password fields post
//! to, the names of those fields, and the last password submitted to each
//! (burp.Zcn0.ZG / Zc / ZW).

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::sync::Arc;
use webprobe_js_static::js_static::external::ScriptStore;
use webprobe_support::hist::HistEntry;
use webprobe_support::sync::Mutex;

/// A password value submitted to a known password field.
#[derive(Clone, Debug, PartialEq)]
pub struct Submitted {
    /// The value as sent (raw, not URL-decoded: burp.Zxo6 keeps `Zwwc.ZO`).
    pub value: String,
    /// The request that submitted it, kept as evidence.
    pub request: Vec<u8>,
}

/// host -> form action path -> password field name -> last value.
type Forms = BTreeMap<String, BTreeMap<String, BTreeMap<String, Option<Submitted>>>>;

#[derive(Default)]
pub struct PassiveState {
    forms: Mutex<Forms>,
    static_js: Mutex<StaticJs>,
    mined: Mutex<Mined>,
    signed_cookies: Mutex<BTreeMap<String, SignedCookie>>,
}

/// The cookies of one name on one host that the known secrets were tried on.
#[derive(Default)]
struct SignedCookie {
    tried: BTreeSet<String>,
    /// The secret is known.
    done: bool,
}

/// Values tried of one cookie name, and cookie names remembered.
const MAX_SIGNED_VALUES: usize = 3;
const MAX_SIGNED_NAMES: usize = 4096;

/// NX-11: what the script mining checks keep between responses.
#[derive(Default)]
struct Mined {
    /// Source maps seen: (URL, the files it names).
    maps: VecDeque<(String, Vec<String>)>,
    /// Scripts whose source map has not been seen: (map URL, exchange).
    waiting: VecDeque<(String, HistEntry)>,
    /// Paths named by scripts, not yet in the site map: (origin, path).
    links: BTreeSet<(String, String)>,
}

/// Most source maps remembered, and most scripts kept waiting for one.
const MAX_SOURCE_MAPS: usize = 64;
const MAX_WAITING_SCRIPTS: usize = 16;
/// Most paths held until the site map takes them.
const MAX_SCRIPT_LINKS: usize = 5_000;

/// S-04: what the static JavaScript analysis keeps between responses, so
/// a page and its external scripts are analysed as one program whichever
/// arrives first.
#[derive(Default)]
struct StaticJs {
    /// Script responses seen, by URL.
    scripts: ScriptStore,
    /// Pages analysed without some of their external scripts.
    pages: VecDeque<WaitingPage>,
}

/// A page whose external scripts had not all been seen when it was
/// analysed. It is analysed again as they arrive.
pub struct WaitingPage {
    pub entry: HistEntry,
    /// URLs of its scripts not seen yet.
    pub waiting: Vec<String>,
    /// Issues already reported for it: (family, ident).
    pub reported: HashSet<(usize, String)>,
}

/// Most pages kept waiting, and the largest response kept.
const MAX_WAITING_PAGES: usize = 16;
const MAX_WAITING_PAGE_BYTES: usize = 2 * 1024 * 1024;

/// The URL of an exchange, as [`webprobe_js_static::js_static::resolve`] writes URLs.
pub fn url_of(e: &HistEntry) -> Option<String> {
    let scheme = if e.https { "https" } else { "http" };
    let host = if e.host.contains(':') {
        format!("[{}]", e.host)
    } else {
        e.host.clone()
    };
    let path = if e.path.starts_with('/') {
        &e.path
    } else {
        "/"
    };
    webprobe_js_static::js_static::resolve(&format!("{scheme}://{host}:{}{path}", e.port), "")
}

/// burp.Zcn0.storePasswordFieldName(String): a value that is likely a real
/// password: 6 characters or more and not one of Burp's placeholders.
fn password_like(v: &str) -> bool {
    v.len() >= 6 && !["password", "script", "javascript"].contains(&v)
}

impl PassiveState {
    pub fn clear(&self) {
        self.forms.lock().clear();
        *self.static_js.lock() = StaticJs::default();
        *self.mined.lock() = Mined::default();
        self.signed_cookies.lock().clear();
    }

    /// Whether the known secrets are still to be tried on `value` of the
    /// signed cookie `key`, which counts as tried from now on.
    pub fn try_signed_cookie(&self, key: &str, value: &str) -> bool {
        let mut cookies = self.signed_cookies.lock();
        if !cookies.contains_key(key) && cookies.len() >= MAX_SIGNED_NAMES {
            return false;
        }
        let cookie = cookies.entry(key.to_string()).or_default();
        !cookie.done
            && cookie.tried.len() < MAX_SIGNED_VALUES
            && cookie.tried.insert(value.to_string())
    }

    /// The secret of the signed cookie `key` was found.
    pub fn signed_cookie_done(&self, key: &str) {
        self.signed_cookies
            .lock()
            .entry(key.to_string())
            .or_default()
            .done = true;
    }

    /// The files of the source map seen at `url`.
    pub fn source_map(&self, url: &str) -> Option<Vec<String>> {
        let mined = self.mined.lock();
        mined
            .maps
            .iter()
            .find(|(u, _)| u == url)
            .map(|(_, files)| files.clone())
    }

    /// A source map was seen at `url`. Returns the scripts that were
    /// waiting for it.
    pub fn source_map_seen(&self, url: &str, files: Vec<String>) -> Vec<HistEntry> {
        let mut mined = self.mined.lock();
        mined.maps.retain(|(u, _)| u != url);
        mined.maps.push_back((url.to_string(), files));
        while mined.maps.len() > MAX_SOURCE_MAPS {
            mined.maps.pop_front();
        }
        let (hit, rest): (VecDeque<_>, VecDeque<_>) = std::mem::take(&mut mined.waiting)
            .into_iter()
            .partition(|(u, _)| u == url);
        mined.waiting = rest;
        hit.into_iter().map(|(_, entry)| entry).collect()
    }

    /// The script of `entry` names a source map at `url` not seen yet (the
    /// oldest goes when the list is full; a very large one is not kept).
    pub fn source_map_awaited(&self, url: &str, entry: &HistEntry) {
        let size = entry.resp_raw.as_ref().map_or(0, |r| r.len());
        if size > MAX_WAITING_PAGE_BYTES {
            return;
        }
        let mut mined = self.mined.lock();
        mined.waiting.push_back((url.to_string(), entry.clone()));
        while mined.waiting.len() > MAX_WAITING_SCRIPTS {
            mined.waiting.pop_front();
        }
    }

    /// Paths on `origin` a script names, for the site map.
    pub fn add_script_links(&self, origin: &str, paths: &[String]) {
        let mut mined = self.mined.lock();
        for path in paths {
            if mined.links.len() >= MAX_SCRIPT_LINKS {
                break;
            }
            mined.links.insert((origin.to_string(), path.clone()));
        }
    }

    /// Take the paths [`Self::add_script_links`] collected.
    pub fn take_script_links(&self) -> BTreeSet<(String, String)> {
        std::mem::take(&mut self.mined.lock().links)
    }

    /// For [`webprobe_js_static::js_static::report::analyse_page`] and its variants:
    /// the external scripts of the page at `page_url` seen so far.
    pub fn scripts_of<'a>(
        &'a self,
        page_url: &'a str,
    ) -> impl FnMut(&str) -> Option<(String, String)> + 'a {
        move |src| {
            let url = webprobe_js_static::js_static::resolve(page_url, src)?;
            let text = self.script(&url)?;
            Some((url, text.to_string()))
        }
    }

    /// The text of the script response seen at `url`.
    pub fn script(&self, url: &str) -> Option<Arc<str>> {
        self.static_js.lock().scripts.get(url)
    }

    /// A script response was seen at `url`. Returns the pages that were
    /// waiting for it, taken off the list (`url` is no longer in their
    /// `waiting`); hand back the ones still waiting with [`Self::page_waits`].
    pub fn script_seen(&self, url: &str, text: &str) -> Vec<WaitingPage> {
        let mut state = self.static_js.lock();
        state.scripts.put(url, text);
        let (mut hit, mut rest) = (Vec::new(), VecDeque::new());
        for mut page in std::mem::take(&mut state.pages) {
            if page.waiting.iter().any(|w| w == url) {
                page.waiting.retain(|w| w != url);
                hit.push(page);
            } else {
                rest.push_back(page);
            }
        }
        state.pages = rest;
        hit
    }

    /// Keep `page` until its remaining scripts are seen (the oldest page
    /// goes when the list is full; a very large page is not kept).
    pub fn page_waits(&self, page: WaitingPage) {
        let size = page.entry.resp_raw.as_ref().map_or(0, |r| r.len());
        if page.waiting.is_empty() || size > MAX_WAITING_PAGE_BYTES {
            return;
        }
        let mut state = self.static_js.lock();
        state.pages.push_back(page);
        while state.pages.len() > MAX_WAITING_PAGES {
            state.pages.pop_front();
        }
    }

    /// A form posting to `host` `path` has a password field `field`
    /// (burp.Zcn0.ZG): remembered without a value unless already known.
    pub fn note_password_field(&self, host: &str, path: &str, field: &str) {
        let mut f = self.forms.lock();
        f.entry(host.to_string())
            .or_default()
            .entry(path.to_string())
            .or_default()
            .entry(field.to_string())
            .or_insert(None);
    }

    /// A request to `host` `path` with these (name, raw value) parameters
    /// (burp.Zcn0.Zc / ZW): each parameter named like a known password field
    /// records its value when it looks like a password, else clears it.
    /// Returns the passwords this request submitted.
    pub fn submit(
        &self,
        host: &str,
        path: &str,
        params: &[(String, String)],
        request: &[u8],
    ) -> Vec<Submitted> {
        let mut f = self.forms.lock();
        let Some(fields) = f.get_mut(host).and_then(|h| h.get_mut(path)) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (name, value) in params {
            if let Some(slot) = fields.get_mut(name) {
                if password_like(value) {
                    let s = Submitted {
                        value: value.clone(),
                        request: request.to_vec(),
                    };
                    *slot = Some(s.clone());
                    out.push(s);
                } else {
                    *slot = None;
                }
            }
        }
        out
    }

    /// Every password submitted earlier on `host`, with the path it was
    /// submitted to (burp.Zcn0.ZQ).
    pub fn submitted_on(&self, host: &str) -> Vec<(String, Submitted)> {
        let f = self.forms.lock();
        f.get(host)
            .map(|paths| {
                paths
                    .iter()
                    .flat_map(|(p, fields)| {
                        fields
                            .values()
                            .flatten()
                            .map(move |s| (p.clone(), s.clone()))
                    })
                    .collect()
            })
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remembers_submitted_passwords_per_host_and_path() {
        let s = PassiveState::default();
        assert!(
            s.submit("h", "/login", &[("pw".into(), "hunter22".into())], b"r")
                .is_empty(),
            "unknown field"
        );
        s.note_password_field("h", "/login", "pw");
        assert!(
            s.submit("h", "/login", &[("pw".into(), "short".into())], b"r")
                .is_empty()
        );
        let got = s.submit(
            "h",
            "/login",
            &[
                ("user".into(), "bob".into()),
                ("pw".into(), "hunter22".into()),
            ],
            b"r",
        );
        assert_eq!(got.len(), 1);
        assert_eq!(
            s.submitted_on("h"),
            vec![("/login".to_string(), got[0].clone())]
        );
        s.note_password_field("h", "/login", "pw");
        assert_eq!(
            s.submitted_on("h").len(),
            1,
            "a known field keeps its value"
        );
        assert!(s.submitted_on("other").is_empty());
        s.clear();
        assert!(s.submitted_on("h").is_empty());
    }
}
