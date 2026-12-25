//! The browser process a page is drawn in, and the DevTools conversation
//! that draws it.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use webprobe_support::browser_sandbox::{self, Off};
use webprobe_support::util;

use super::recorded::Recorded;
use super::{Document, MAX_PIXELS, MAX_SIDE, Page, Picture, RenderError, Setup, subresource};
use crate::cdp;

/// How long a write to the browser may take.
const WRITE: Duration = Duration::from_secs(8);
/// What a page gets after its load event, without and with scripts.
const SETTLE: Duration = Duration::from_millis(100);
const SETTLE_SCRIPTS: Duration = Duration::from_millis(1000);
/// The largest DevTools message taken: a picture, in base64.
const MAX_MESSAGE: usize = 64 * 1024 * 1024;

/// The proxy everything goes to, and that is never found: the resolver rule
/// in [`FLAGS`] has no exception for it. There is no port to be taken over
/// by another program, as there would be with an unused loopback port.
const NO_PROXY: &str = "http://render.invalid:9";
/// Chromium goes straight to loopback addresses unless told not to.
const NO_BYPASS: &str = "<-loopback>";

/// The first layer: what holds even when DevTools does not.
const FLAGS: &[&str] = &[
    "--headless=new",
    "--disable-gpu",
    "--host-resolver-rules=MAP * ~NOTFOUND",
    "--disable-quic",
    "--no-pings",
    "--dns-prefetch-disable",
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-background-networking",
    "--disable-component-update",
    "--disable-sync",
    "--disable-default-apps",
    "--disable-extensions",
    "--disable-domain-reliability",
    "--disable-client-side-phishing-detection",
    "--disable-features=Translate,OptimizationHints,MediaRouter,AutofillServerCommunication,CertificateTransparencyComponentUpdater,SafeBrowsing,HttpsUpgrades,Prerender2",
    "--metrics-recording-only",
    "--mute-audio",
    "--hide-scrollbars",
    // The browser picks a free port and says which.
    "--remote-debugging-port=0",
];

/// Run before a page's own scripts: the two ways to a peer that are not
/// requests. The process has no route for them either.
const NO_PEERS_JS: &str = "for (const n of ['RTCPeerConnection', 'webkitRTCPeerConnection', 'WebTransport']) \
     Object.defineProperty(window, n, {value: undefined, writable: false, configurable: false});";

/// A running browser, ended with everything it started when dropped.
pub(super) struct Browser {
    child: Child,
    bin: PathBuf,
    off: Option<Off>,
    profile: PathBuf,
    link: Link,
}

impl Browser {
    /// Start `bin` on an empty profile and connect to it.
    pub(super) fn start(
        bin: &Path,
        off: Option<Off>,
        limit: Duration,
        stop: &AtomicBool,
    ) -> Result<Browser, RenderError> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let profile = std::env::temp_dir().join(format!(
            "webprobe-render-{}-{}-{:x}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
            util::now_millis(),
        ));
        let mut cmd = webprobe_support::program::command(bin);
        webprobe_support::child_env::restore(&mut cmd);
        util::own_process_group(&mut cmd);
        let mut child = cmd
            .args(browser_sandbox::args_of(off))
            .args(FLAGS)
            .arg(format!("--proxy-server={NO_PROXY}"))
            .arg(format!("--proxy-bypass-list={NO_BYPASS}"))
            .arg(format!("--user-data-dir={}", profile.display()))
            .arg("about:blank")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| RenderError::browser("start", e))?;
        let connected = endpoint(&mut child, limit, stop).and_then(|url| Link::open(&url));
        match connected {
            Ok(link) => Ok(Browser {
                child,
                bin: bin.to_path_buf(),
                off,
                profile,
                link,
            }),
            Err(e) => {
                end(&mut child, &profile);
                Err(e)
            }
        }
    }

    /// Whether this is a live `bin`, started with the sandbox as `off` says.
    pub(super) fn serves(&mut self, bin: &Path, off: Option<Off>) -> bool {
        self.bin == bin && self.off == off && matches!(self.child.try_wait(), Ok(None))
    }

    pub(super) fn draw(
        &mut self,
        page: &Page,
        document: &Document,
        recorded: &mut dyn Recorded,
        setup: Setup,
        stop: &AtomicBool,
    ) -> Result<Finished, RenderError> {
        self.link.draw(page, document, recorded, setup, stop)
    }

    #[cfg(test)]
    pub(super) fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Navigate a page that has none of the DevTools guards, to show what
    /// the process layer holds by itself; the navigation's error.
    #[cfg(test)]
    pub(super) fn open_unguarded(&mut self, url: &str, limit: Duration) -> Option<String> {
        let document = Document {
            url: url.to_string(),
            url_known: true,
            headers: Vec::new(),
            body: Vec::new(),
        };
        let mut page = Drawing {
            link: &mut self.link,
            session: None,
            deadline: Instant::now() + limit,
            stop: &AtomicBool::new(false),
            guard: Guard::new(&document),
            recorded: &mut super::recorded::Nothing,
            used: 0,
            loaded: false,
        };
        let target = page
            .call_for(
                "Target.createTarget",
                json!({"url": "about:blank"}),
                "/targetId",
            )
            .unwrap();
        let session = page
            .call_for(
                "Target.attachToTarget",
                json!({"targetId": target, "flatten": true}),
                "/sessionId",
            )
            .unwrap();
        page.session = Some(session);
        let result = page.call("Page.navigate", json!({"url": url})).unwrap();
        result["errorText"].as_str().map(str::to_string)
    }
}

impl Drop for Browser {
    fn drop(&mut self) {
        end(&mut self.child, &self.profile);
    }
}

/// End the whole browser tree and remove its profile.
fn end(child: &mut Child, profile: &Path) {
    util::kill_process_tree(
        child.id(),
        Some(&profile.display().to_string()),
        Duration::from_secs(1),
    );
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(profile);
}

/// The DevTools address the browser prints when it is ready.
fn endpoint(child: &mut Child, limit: Duration, stop: &AtomicBool) -> Result<String, RenderError> {
    let failed = |why: &str| RenderError::browser("start", why);
    let stderr = child.stderr.take().ok_or_else(|| failed("no output"))?;
    let (tx, rx) = channel();
    // Reads until the browser ends, so its output never fills the pipe.
    util::try_spawn_named("render-browser-log", move || {
        for line in BufReader::new(stderr).split(b'\n').map_while(Result::ok) {
            let line = String::from_utf8_lossy(&line);
            if let Some((_, url)) = line.split_once("DevTools listening on ") {
                let _ = tx.send(url.trim().to_string());
            }
        }
    })
    .map_err(|e| RenderError::browser("start", e))?;
    let deadline = Instant::now() + limit;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left.min(Duration::from_millis(200))) {
            Ok(url) => return Ok(url),
            Err(RecvTimeoutError::Disconnected) => return Err(failed("it ended at once")),
            Err(RecvTimeoutError::Timeout) => {}
        }
        if stop.load(Ordering::SeqCst) {
            return Err(RenderError::Stopped);
        }
        if Instant::now() >= deadline {
            return Err(RenderError::Timeout("start".into()));
        }
    }
}

/// A page's picture, and whether the browser is fit for another page: not
/// when it has not confirmed that this one is gone.
#[derive(Debug)]
pub(super) struct Finished {
    pub(super) picture: Picture,
    pub(super) cleared: bool,
}

/// The connection to a browser.
pub(super) struct Link {
    socket: cdp::Socket,
    next: u64,
}

impl Link {
    pub(super) fn open(url: &str) -> Result<Link, RenderError> {
        let mut socket = cdp::open(url).map_err(|e| RenderError::browser("connect", e))?;
        socket
            .get_ref()
            .set_write_timeout(Some(WRITE))
            .map_err(|e| RenderError::browser("connect", e))?;
        socket.set_config(|c| {
            c.max_frame_size = Some(MAX_MESSAGE);
            c.max_message_size = Some(MAX_MESSAGE);
        });
        Ok(Link { socket, next: 1 })
    }

    /// Draw `document` in a context of its own.
    pub(super) fn draw(
        &mut self,
        page: &Page,
        document: &Document,
        recorded: &mut dyn Recorded,
        setup: Setup,
        stop: &AtomicBool,
    ) -> Result<Finished, RenderError> {
        let mut drawing = Drawing {
            link: self,
            session: None,
            deadline: Instant::now() + setup.limits.page,
            stop,
            guard: Guard::new(document),
            recorded,
            used: 0,
            loaded: false,
        };
        let context = drawing.arm(page, setup)?;
        let picture = drawing.shoot(page, document, setup.limits.load)?;
        // The page is done with: a browser slow to clear it away does not
        // take the picture with it.
        drawing.session = None;
        drawing.deadline = Instant::now() + setup.limits.dispose;
        let cleared = drawing
            .call(
                "Target.disposeBrowserContext",
                json!({"browserContextId": context}),
            )
            .is_ok();
        Ok(Finished { picture, cleared })
    }
}

/// What a held request gets.
#[derive(Debug, PartialEq)]
pub(super) enum Verdict {
    /// The stored response: the page itself, once.
    Serve,
    /// Something the page loads: the recorded response, or refused.
    Recorded,
    /// Let through: the bytes are in the URL, there is nothing to send.
    Inline,
    /// Refused, with the DevTools reason.
    Refuse(&'static str),
}

/// What a page loads that a recorded response can answer. Frames and
/// workers are not among them: they would be pages of their own.
const LOADED: &[&str] = &[
    "Stylesheet",
    "Image",
    "Font",
    "Script",
    "Media",
    "XHR",
    "Fetch",
];

/// Decides on every request of the page.
pub(super) struct Guard<'a> {
    document: &'a Document,
    pub(super) main_frame: String,
    /// The command that answered the page's navigation, once it has been.
    pub(super) served: Option<u64>,
}

impl<'a> Guard<'a> {
    pub(super) fn new(document: &'a Document) -> Self {
        Self {
            document,
            main_frame: String::new(),
            served: None,
        }
    }

    /// The first navigation of the main frame is ours: until then the page
    /// is blank and asks for nothing. Its URL is not compared, since the
    /// browser writes some of them differently than they were stored.
    pub(super) fn verdict(&self, held: &Value) -> Verdict {
        let url = held["request"]["url"].as_str().unwrap_or("");
        let main = held["resourceType"] == "Document"
            && !self.main_frame.is_empty()
            && held["frameId"] == self.main_frame.as_str();
        if main && self.served.is_none() {
            Verdict::Serve
        } else if main {
            // "Aborted" leaves the page that is there in place; any other
            // reason replaces it with an error page.
            Verdict::Refuse("Aborted")
        } else if url.starts_with("data:") || url.starts_with("blob:") {
            Verdict::Inline
        } else if held["request"]["method"] == "GET"
            && LOADED.iter().any(|kind| held["resourceType"] == *kind)
            && (url.starts_with("http://") || url.starts_with("https://"))
        {
            Verdict::Recorded
        } else {
            Verdict::Refuse("BlockedByClient")
        }
    }
}

struct Drawing<'a> {
    link: &'a mut Link,
    /// The page's session; None addresses the browser.
    session: Option<String>,
    deadline: Instant,
    stop: &'a AtomicBool,
    guard: Guard<'a>,
    recorded: &'a mut dyn Recorded,
    /// How many recorded responses the page was given.
    used: u32,
    loaded: bool,
}

impl Drawing<'_> {
    fn send(
        &mut self,
        session: Option<&str>,
        method: &str,
        params: Value,
    ) -> Result<u64, RenderError> {
        let id = self.link.next;
        self.link.next += 1;
        let mut message = json!({"id": id, "method": method, "params": params});
        if let Some(session) = session {
            message["sessionId"] = json!(session);
        }
        self.link
            .socket
            .send(tungstenite::Message::text(message.to_string()))
            .map_err(|e| RenderError::browser(method, e))?;
        Ok(id)
    }

    /// The next message, or None when none came in this slice of time.
    fn read(&mut self, step: &str) -> Result<Option<Value>, RenderError> {
        use std::io::ErrorKind::{Interrupted, TimedOut, WouldBlock};
        if self.stop.load(Ordering::SeqCst) {
            return Err(RenderError::Stopped);
        }
        if Instant::now() >= self.deadline {
            return Err(RenderError::Timeout(step.to_string()));
        }
        match self.link.socket.read() {
            Ok(tungstenite::Message::Text(text)) => Ok(serde_json::from_str(text.as_str()).ok()),
            Ok(_) => Ok(None),
            Err(tungstenite::Error::Io(e))
                if matches!(e.kind(), WouldBlock | TimedOut | Interrupted) =>
            {
                Ok(None)
            }
            Err(e) => Err(RenderError::browser(step, e)),
        }
    }

    /// Send a command and wait for its result. An error object is an error:
    /// no guard is taken for set because the browser does not know it.
    fn call(&mut self, method: &str, params: Value) -> Result<Value, RenderError> {
        let session = self.session.clone();
        let id = self.send(session.as_deref(), method, params)?;
        loop {
            let Some(mut message) = self.read(method)? else {
                continue;
            };
            if message["id"].as_u64() != Some(id) {
                self.event(&message)?;
                continue;
            }
            if let Some(error) = message.get("error") {
                let why = error["message"].as_str().unwrap_or("refused");
                return Err(RenderError::browser(method, why));
            }
            return Ok(message["result"].take());
        }
    }

    /// [`Self::call`] for a result that must hold the text `field`.
    fn call_for(
        &mut self,
        method: &str,
        params: Value,
        field: &str,
    ) -> Result<String, RenderError> {
        let result = self.call(method, params)?;
        result
            .pointer(field)
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| RenderError::browser(method, format!("no {field} in the answer")))
    }

    fn event(&mut self, message: &Value) -> Result<(), RenderError> {
        if message["method"] == "Page.loadEventFired" {
            self.loaded = true;
        }
        // The browser did not take the page it was given.
        if self.guard.served.is_some()
            && message["id"].as_u64() == self.guard.served
            && let Some(error) = message.get("error")
        {
            let why = error["message"].as_str().unwrap_or("refused");
            return Err(RenderError::browser("Fetch.fulfillRequest", why));
        }
        if message["method"] != "Fetch.requestPaused" {
            return Ok(());
        }
        let held = &message["params"];
        let request = &held["requestId"];
        let session = message["sessionId"].as_str();
        match self.guard.verdict(held) {
            Verdict::Serve => {
                let document = self.guard.document;
                let id = self.fulfil(session, request, &document.headers, &document.body)?;
                self.guard.served = Some(id);
            }
            Verdict::Recorded => {
                let url = held["request"]["url"].as_str().unwrap_or("");
                let kind = held["resourceType"].as_str().unwrap_or("");
                let answer = self.recorded.answer(url);
                match answer.and_then(|response| subresource(&response, kind)) {
                    Some((headers, body)) => {
                        self.fulfil(session, request, &headers, &body)?;
                        self.used += 1;
                    }
                    None => self.refuse(session, request, "BlockedByClient")?,
                }
            }
            Verdict::Inline => {
                self.send(
                    session,
                    "Fetch.continueRequest",
                    json!({"requestId": request}),
                )?;
            }
            Verdict::Refuse(reason) => self.refuse(session, request, reason)?,
        }
        Ok(())
    }

    /// Answer a held request with stored bytes; the command's id.
    fn fulfil(
        &mut self,
        session: Option<&str>,
        request: &Value,
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<u64, RenderError> {
        let headers: Vec<Value> = headers
            .iter()
            .map(|(name, value)| json!({"name": name, "value": value}))
            .collect();
        let params = json!({
            "requestId": request,
            // Always 200: a stored redirect or error page is drawn as the
            // page it carries.
            "responseCode": 200,
            "responseHeaders": headers,
            "body": util::b64_encode(body),
        });
        self.send(session, "Fetch.fulfillRequest", params)
    }

    fn refuse(
        &mut self,
        session: Option<&str>,
        request: &Value,
        reason: &str,
    ) -> Result<(), RenderError> {
        self.send(
            session,
            "Fetch.failRequest",
            json!({"requestId": request, "errorReason": reason}),
        )?;
        Ok(())
    }

    /// Open an empty page in a context of its own and set every guard on
    /// it. The first one the browser does not accept ends the drawing, and
    /// nothing has been loaded by then. Returns the context.
    fn arm(&mut self, page: &Page, setup: Setup) -> Result<String, RenderError> {
        let context = self.call_for(
            "Target.createBrowserContext",
            json!({
                "disposeOnDetach": true,
                "proxyServer": NO_PROXY,
                "proxyBypassList": NO_BYPASS,
            }),
            "/browserContextId",
        )?;
        self.call(
            "Browser.setDownloadBehavior",
            json!({"behavior": "deny", "browserContextId": context}),
        )?;
        let target = self.call_for(
            "Target.createTarget",
            json!({"url": "about:blank", "browserContextId": context}),
            "/targetId",
        )?;
        let session = self.call_for(
            "Target.attachToTarget",
            json!({"targetId": target, "flatten": true}),
            "/sessionId",
        )?;
        self.session = Some(session);
        self.call("Page.enable", json!({}))?;
        self.guard.main_frame =
            self.call_for("Page.getFrameTree", json!({}), "/frameTree/frame/id")?;
        self.call("Network.enable", json!({}))?;
        // A target the page starts waits for a debugger that never lets it
        // run: it would not be under the request guard.
        self.call(
            "Target.setAutoAttach",
            json!({"autoAttach": true, "waitForDebuggerOnStart": true, "flatten": true}),
        )?;
        self.call("Network.setBypassServiceWorker", json!({"bypass": true}))?;
        self.call(
            "Network.setBlockedURLs",
            json!({"urls": ["ws://*", "wss://*", "ftp://*", "file://*"]}),
        )?;
        if setup.offline {
            self.call(
                "Network.emulateNetworkConditions",
                json!({
                    "offline": true,
                    "latency": 0,
                    "downloadThroughput": -1,
                    "uploadThroughput": -1,
                }),
            )?;
        }
        self.call(
            "Emulation.setDeviceMetricsOverride",
            json!({"width": page.width, "height": 800, "deviceScaleFactor": 1, "mobile": false}),
        )?;
        self.call(
            "Emulation.setScriptExecutionDisabled",
            json!({"value": !page.scripts}),
        )?;
        if page.scripts {
            self.call(
                "Page.addScriptToEvaluateOnNewDocument",
                json!({"source": NO_PEERS_JS}),
            )?;
        }
        self.call(
            "Fetch.enable",
            json!({"patterns": [{"urlPattern": "*", "requestStage": "Request"}]}),
        )?;
        Ok(context)
    }

    /// Load the page, let it settle and take its picture.
    fn shoot(
        &mut self,
        page: &Page,
        document: &Document,
        load: Duration,
    ) -> Result<Picture, RenderError> {
        self.loaded = false;
        // Without the request guard this would meet the proxy that is not
        // there and fail: the page comes from us or not at all.
        let navigated = self.call("Page.navigate", json!({"url": document.url}))?;
        if let Some(error) = navigated["errorText"].as_str().filter(|e| !e.is_empty()) {
            return Err(RenderError::browser("Page.navigate", error));
        }
        self.settle(Instant::now() + load, true)?;
        let settle = if page.scripts { SETTLE_SCRIPTS } else { SETTLE };
        self.settle(Instant::now() + settle, false)?;
        // What is on screen is the page that was served, not one it went to
        // or an error page in its place.
        let shown = self.call_for("Page.getFrameTree", json!({}), "/frameTree/frame/loaderId")?;
        if self.guard.served.is_none() || navigated["loaderId"].as_str() != Some(shown.as_str()) {
            return Err(RenderError::browser(
                "Page.navigate",
                "another page is shown",
            ));
        }
        let layout = self.call("Page.getLayoutMetrics", json!({}))?;
        let full = layout["cssContentSize"]["height"]
            .as_f64()
            .ok_or_else(|| RenderError::browser("Page.getLayoutMetrics", "no page height"))?;
        let width = page.width.max(1);
        let most = page.max_side.min(MAX_SIDE).min(MAX_PIXELS / width).max(1);
        let cut = full > f64::from(most);
        let height = if cut {
            most
        } else {
            (full.ceil() as u32).max(1)
        };
        let shot = self.call_for(
            "Page.captureScreenshot",
            json!({
                "format": "png",
                "captureBeyondViewport": true,
                "clip": {"x": 0, "y": 0, "width": width, "height": height, "scale": 1},
            }),
            "/data",
        )?;
        let png = util::b64_decode(&shot)
            .map_err(|e| RenderError::browser("Page.captureScreenshot", e))?;
        Ok(Picture {
            png,
            width,
            height,
            cut,
            url_known: document.url_known,
            recorded: self.used,
        })
    }

    /// Answer the page's requests until `until`, or until it has loaded.
    fn settle(&mut self, until: Instant, stop_at_load: bool) -> Result<(), RenderError> {
        while Instant::now() < until && !(stop_at_load && self.loaded) {
            if let Some(message) = self.read("the page")? {
                self.event(&message)?;
            }
        }
        Ok(())
    }
}
