//! A picture of a stored response, drawn by Chromium (#1707).
//!
//! The page is hostile content, and drawing it must not send anything: a
//! request would tell the target that its page was looked at, and from
//! where. So the browser that draws is one of its own, never the crawler's,
//! and two layers stand between the page and the network:
//!
//! - the process has no way out. Its only proxy has a name it is told not to
//!   resolve, as every name, and loopback is not exempt from the proxy;
//! - every request is held through DevTools. The stored response answers the
//!   first navigation. What the page loads is answered from the project's
//!   own history where that has the exact address, and refused otherwise.
//!
//! The page keeps its real URL, so its relative links read as they did, but
//! it is given an opaque origin (a CSP sandbox): it has no storage and no
//! cookies, and it is not the site it came from. Scripts are off unless
//! asked for, and are not run at all where the browser has no sandbox of
//! its own.
//!
//! A guard that cannot be set means no picture: the page is only navigated
//! to once every one of them has been accepted.

mod browser;
pub mod recorded;
#[cfg(test)]
mod tests;
pub mod worker;

use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use webprobe_codec::codec;
use webprobe_support::browser_sandbox::{self, Off};
use webprobe_support::{mime, util};

use browser::Browser;
use recorded::{History, Recorded};

/// The largest body that is drawn, as stored and decoded.
pub const MAX_BODY: usize = 4 * 1024 * 1024;
/// The largest picture, in pixels (32 MB once decoded).
const MAX_PIXELS: u32 = 8_000_000;
/// The longest side of a picture.
pub const MAX_SIDE: u32 = 8192;
/// The address of a page whose own is not known. Relative links lead
/// nowhere from it.
const NO_URL: &str = "http://render.invalid/";
/// Why a page's scripts are not run ([`RenderError::ScriptsNeedSandbox`]).
pub const SCRIPTS_NEED_SANDBOX: &str =
    "the browser has no sandbox on this system, so scripts from a stored page are not run";

/// A stored response to draw, and how.
#[derive(Clone, Debug)]
pub struct Page {
    /// The whole response, head and body, as stored.
    pub response: Vec<u8>,
    /// Where it came from, when known.
    pub url: Option<String>,
    /// When it was recorded (seconds), to pick what was recorded with it.
    pub at: Option<u64>,
    /// Where to look for what the page loads; None leaves all of it out.
    pub history: Option<History>,
    /// Run the page's scripts (still without a network).
    pub scripts: bool,
    /// The width the page is laid out for.
    pub width: u32,
    /// The tallest picture the viewer can show; at most [`MAX_SIDE`].
    pub max_side: u32,
}

/// The page as drawn.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Picture {
    pub png: Vec<u8>,
    pub width: u32,
    pub height: u32,
    /// The page is taller than the picture.
    pub cut: bool,
    /// The page's address was known, so its relative links resolved.
    pub url_known: bool,
    /// How many of the files it loads were recorded, and used.
    pub recorded: u32,
}

/// Why there is no picture. The text completes "Text view: ...".
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RenderError {
    #[error("no browser available")]
    NoBrowser,
    #[error("the response is truncated")]
    Truncated,
    #[error("the response is larger than 4 MB")]
    TooLarge,
    #[error("the response has no body")]
    Empty,
    #[error("the response is not an HTML or SVG page")]
    NotAPage,
    #[error("the response's content encoding could not be undone")]
    Encoding,
    #[error("{SCRIPTS_NEED_SANDBOX}")]
    ScriptsNeedSandbox,
    /// The browser did not start, refused a command or went away.
    #[error("the browser failed ({step}: {why})")]
    Browser { step: String, why: String },
    /// The step the time ran out in.
    #[error("the browser took too long ({0})")]
    Timeout(String),
    #[error("drawing was stopped")]
    Stopped,
}

impl RenderError {
    fn browser(step: &str, why: impl std::fmt::Display) -> Self {
        Self::Browser {
            step: step.to_string(),
            why: why.to_string(),
        }
    }
}

/// Whether the response is one a browser draws as a page: HTML or SVG, by
/// its Content-Type or, without one, by how its body starts.
pub fn is_page(response: &[u8]) -> bool {
    let parts = util::parse_http(response);
    let stated = util::get_header(&parts.headers, "Content-Type");
    page_type(
        stated.as_deref(),
        &response[parts.head_len.min(response.len())..],
    )
    .is_some()
}

/// The Content-Type to draw a body as, or None when it is not a page.
fn page_type(stated: Option<&str>, body: &[u8]) -> Option<String> {
    const HTML: u16 = 256;
    const SVG: u16 = 518;
    let stated = stated.map(str::trim).filter(|s| !s.is_empty());
    let code = stated.map_or_else(|| mime::sniff(body), mime::stated_code);
    let plain = match code {
        HTML => "text/html",
        SVG => "image/svg+xml",
        _ => return None,
    };
    Some(stated.filter(|s| sendable(s)).unwrap_or(plain).to_string())
}

/// A header value the browser accepts back as it is.
fn sendable(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b == b'\t' || (b' '..=b'~').contains(&b))
}

/// What the browser is given for the page.
#[derive(Clone, Debug)]
struct Document {
    url: String,
    url_known: bool,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

/// The stored response as the browser is to receive it: decoded, and with
/// only the headers that change how a page looks. The rest would store
/// something (Set-Cookie), send something (Link, Report-To, NEL) or lead
/// away from the page (Refresh, Location).
fn document(page: &Page) -> Result<Document, RenderError> {
    let parts = util::parse_http(&page.response);
    let raw = &page.response[parts.head_len.min(page.response.len())..];
    if raw.is_empty() {
        return Err(RenderError::Empty);
    }
    let body = decoded(&parts, raw)?;
    let stated = util::get_header(&parts.headers, "Content-Type");
    let kind = page_type(stated.as_deref(), &body).ok_or(RenderError::NotAPage)?;
    let mut headers = vec![("Content-Type".to_string(), kind)];
    for (name, value) in &parts.headers {
        let kept = match name.to_ascii_lowercase().as_str() {
            "content-language" | "referrer-policy" => Some(value.clone()),
            "content-security-policy" => Some(without_reports(value)),
            _ => None,
        };
        if let Some(value) = kept.filter(|v| !v.is_empty() && sendable(v)) {
            headers.push((name.clone(), value));
        }
    }
    headers.push(("Content-Security-Policy".into(), policy(page.scripts)));
    let known = page
        .url
        .as_deref()
        .map(|u| u.split('#').next().unwrap_or(u))
        .filter(|u| u.starts_with("http://") || u.starts_with("https://"));
    Ok(Document {
        url: known.unwrap_or(NO_URL).to_string(),
        url_known: known.is_some(),
        headers,
        body,
    })
}

/// A stored body as the server meant it: whole, and with its transfer and
/// content codings undone.
fn decoded(parts: &util::HttpParts, raw: &[u8]) -> Result<Vec<u8>, RenderError> {
    let header = |name: &str| util::get_header(&parts.headers, name);
    if raw.len() > MAX_BODY {
        return Err(RenderError::TooLarge);
    }
    let chunked =
        header("Transfer-Encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    let body = if chunked {
        match codec::decode_chunked(raw) {
            Some((body, _)) => body,
            None if starts_with_a_chunk(raw) => return Err(RenderError::Truncated),
            // Stored with the chunks already joined.
            None => raw.to_vec(),
        }
    } else {
        let declared = header("Content-Length").and_then(|v| v.trim().parse::<usize>().ok());
        if declared.is_some_and(|n| n > raw.len()) {
            return Err(RenderError::Truncated);
        }
        raw.to_vec()
    };
    let body = match header("Content-Encoding").filter(|e| !e.trim().is_empty()) {
        Some(encoding) if !encoding.trim().eq_ignore_ascii_case("identity") => {
            let plain = codec::decode_content(&body, &encoding);
            // Unchanged: it was stored decoded, or it cannot be decoded.
            if plain == body
                && std::str::from_utf8(&body).is_err()
                && page_type(None, &body).is_none()
            {
                return Err(RenderError::Encoding);
            }
            plain
        }
        _ => body,
    };
    if body.len() > MAX_BODY {
        return Err(RenderError::TooLarge);
    }
    Ok(body)
}

/// A recorded answer as the browser is given it: its headers and its body.
type HeadersAndBody = (Vec<(String, String)>, Vec<u8>);

/// A recorded response as the page is given it for a request of the
/// DevTools resource type `kind`: its body, and the headers that decide how
/// it is used. None when it was not stored whole.
///
/// The page has an opaque origin, and a font is only used across origins
/// with the server's leave, so a font gets that here. Nothing else does
/// unless it was recorded as open to all: a script could otherwise read
/// what the project holds of another site.
fn subresource(response: &[u8], kind: &str) -> Option<HeadersAndBody> {
    const OPEN: &str = "Access-Control-Allow-Origin";
    let parts = util::parse_http(response);
    let body = decoded(&parts, &response[parts.head_len.min(response.len())..]).ok()?;
    let mut headers: Vec<(String, String)> = ["Content-Type", "X-Content-Type-Options"]
        .into_iter()
        .filter_map(|name| Some((name.to_string(), util::get_header(&parts.headers, name)?)))
        .filter(|(_, value)| sendable(value))
        .collect();
    let open = util::get_header(&parts.headers, OPEN).is_some_and(|v| v.trim() == "*");
    if open || kind == "Font" {
        headers.push((OPEN.into(), "*".into()));
    }
    Some((headers, body))
}

/// Whether a body begins with a chunk size line.
fn starts_with_a_chunk(raw: &[u8]) -> bool {
    let line = raw.split(|&b| b == b'\n').next().unwrap_or_default();
    let size = line.split(|&b| b == b';').next().unwrap_or_default();
    let size = size.trim_ascii();
    !size.is_empty() && size.len() <= 16 && size.iter().all(u8::is_ascii_hexdigit)
}

/// The policy a page is drawn under, beside its own. `sandbox` gives it an
/// opaque origin and takes away forms, popups, dialogs and downloads. No
/// frame or worker is made, since each could be a target of its own that the
/// request guard does not watch. `http:` does not cover `ws:`, which DevTools
/// does not hold back either.
fn policy(scripts: bool) -> String {
    let scripts = if scripts {
        "sandbox allow-scripts"
    } else {
        "sandbox; script-src 'none'"
    };
    format!(
        "{scripts}; frame-src 'none'; worker-src 'none'; object-src 'none'; \
         connect-src http: https:; webrtc 'block'"
    )
}

/// A Content-Security-Policy without the directives that send reports: the
/// browser posts those by itself, outside the page's own requests.
fn without_reports(value: &str) -> String {
    value
        .split(',')
        .map(|policy| {
            policy
                .split(';')
                .map(str::trim)
                .filter(|directive| {
                    let name = directive.split_whitespace().next().unwrap_or("");
                    !name.is_empty()
                        && !name.eq_ignore_ascii_case("report-uri")
                        && !name.eq_ignore_ascii_case("report-to")
                })
                .collect::<Vec<_>>()
                .join("; ")
        })
        .filter(|policy| !policy.is_empty())
        .collect::<Vec<_>>()
        .join(", ")
}

/// How long each part of a drawing may take. Running out of any but the
/// last two means no picture.
#[derive(Clone, Copy, Debug)]
struct Limits {
    /// For the browser to start.
    start: Duration,
    /// For one page, from the first command to its picture.
    page: Duration,
    /// For the load event. Nothing comes from a network, so a page that has
    /// not loaded by then is drawn as far as it got.
    load: Duration,
    /// For the browser to clear up after a page. One that takes longer is
    /// ended; the picture is there already.
    dispose: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            start: Duration::from_secs(15),
            page: Duration::from_secs(8),
            load: Duration::from_secs(3),
            dispose: Duration::from_secs(1),
        }
    }
}

/// How a page is drawn. Only tests change it.
#[derive(Clone, Copy, Debug)]
struct Setup {
    /// Tell the page's network stack it is offline, as a further layer.
    offline: bool,
    limits: Limits,
    /// Tests of what a script can reach run where the browser has no
    /// sandbox too (CI and root): the page is the test's own.
    #[cfg(test)]
    trust_scripts: bool,
}

impl Default for Setup {
    fn default() -> Self {
        Self {
            offline: true,
            limits: Limits::default(),
            #[cfg(test)]
            trust_scripts: false,
        }
    }
}

impl Setup {
    /// Refuse scripts in a browser that runs without its sandbox: a hole in
    /// its script engine would then be one in the tester's account.
    fn admit(self, scripts: bool, off: Option<Off>) -> Result<(), RenderError> {
        #[cfg(test)]
        if self.trust_scripts {
            return Ok(());
        }
        if scripts && off.is_some() {
            return Err(RenderError::ScriptsNeedSandbox);
        }
        Ok(())
    }
}

/// Whether scripts are already known to be refused, without starting a
/// browser to find out: cheap enough to ask while a frame is drawn.
pub fn scripts_refused() -> bool {
    browser_sandbox::off_without_trial().is_some()
}

/// Draws pages, one at a time, in a browser it keeps between them.
struct Renderer {
    browser: Option<Browser>,
    stop: Arc<AtomicBool>,
}

impl Renderer {
    /// A renderer that gives up soon after `stop` is set.
    fn new(stop: Arc<AtomicBool>) -> Self {
        Self {
            browser: None,
            stop,
        }
    }

    /// Draw `page` with what `recorded` has of the files it loads. Blocks
    /// until it is drawn or has failed, within seconds.
    fn draw(&mut self, page: &Page, recorded: &mut dyn Recorded) -> Result<Picture, RenderError> {
        self.draw_with(page, recorded, Setup::default())
    }

    fn draw_with(
        &mut self,
        page: &Page,
        recorded: &mut dyn Recorded,
        setup: Setup,
    ) -> Result<Picture, RenderError> {
        setup.admit(page.scripts, browser_sandbox::off_without_trial())?;
        let document = document(page)?;
        let bin = webprobe_support::paths::chromium().map_err(|_| RenderError::NoBrowser)?;
        let off = browser_sandbox::off_for(&bin);
        setup.admit(page.scripts, off)?;
        // One that ended, or was started under another setting, is replaced.
        if self.browser.as_mut().is_some_and(|b| !b.serves(&bin, off)) {
            self.browser = None;
        }
        let browser = match &mut self.browser {
            Some(browser) => browser,
            none => none.insert(Browser::start(&bin, off, setup.limits.start, &self.stop)?),
        };
        let drawn = browser.draw(page, &document, recorded, setup, &self.stop);
        if !matches!(&drawn, Ok(drawn) if drawn.cleared) {
            // Whatever state it is in, the next page does not inherit it.
            self.browser = None;
        }
        drawn.map(|drawn| drawn.picture)
    }
}
