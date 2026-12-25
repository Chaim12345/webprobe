//! The browser of the browser crawls: one process, started when the first
//! crawl needs it and shared by all of them (#2162). Starting a browser takes
//! longer than most pages do, and each start URL used to start its own.
//!
//! A crawl gets a [`Tab`]: a page in a browser context of its own, so its
//! cookies, storage and cache are no other crawl's. All of its requests go to
//! the proxy it names (`crawl_confine.rs`); the browser by itself has none
//! that answers. The process ends when nobody holds it any more ([`hold`]).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Sender, channel};
use std::time::{Duration, Instant};

use serde_json::json;
use webprobe_support::driven_browser::{self, DrivenBrowser};
use webprobe_support::sync::Mutex;

use crate::cdp::{CdpError, http_get_local};
use crate::crawl::Cdp;
use crate::net::Shared;

/// How long a browser may take until it answers.
const START: Duration = Duration::from_secs(15);

/// The proxy of the browser itself, which is never found: only a context's
/// own leads anywhere.
const NO_PROXY: &str = "http://crawl.invalid:9";
/// Chromium goes straight to loopback addresses unless told not to.
const NO_BYPASS: &str = "<-loopback>";

crate::net::tool_slot!(
    /// The shared browser, and who holds it.
    CrawlBrowser(Mutex<Held>)
);

#[derive(Default)]
struct Held {
    holders: usize,
    /// One of each engine at most.
    running: Vec<Arc<Running>>,
}

/// What a crawl can be driven with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Engine {
    Chromium,
    /// `any_certificate`: the build that takes one.
    Obscura {
        any_certificate: bool,
    },
}

/// Why there is no shared browser for a crawl.
#[derive(Debug)]
pub enum Unavailable {
    /// It runs, and its contexts are not apart from each other: a crawl needs
    /// a browser of its own.
    Mixes,
    Failed(String),
}

/// Keeps the shared browser between crawls; it ends with the last of these.
/// Nothing is started by holding it.
pub struct Hold(CrawlBrowser);

pub fn hold(shared: &Shared) -> Hold {
    let slot: CrawlBrowser = shared.tool_state.get_or_insert();
    slot.lock().holders += 1;
    Hold(slot)
}

impl Hold {
    /// The shared browser, started when there is none or it has ended.
    /// Crawls that ask at once wait for the one that starts it.
    pub fn browser(
        &self,
        shared: &Shared,
        bin: &Path,
        engine: &Engine,
    ) -> Result<Arc<Running>, Unavailable> {
        static MIXES: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
        let mut held = self.0.lock();
        held.running.retain(|r| r.is_running());
        if let Some(running) = held.running.iter().find(|r| r.engine == *engine) {
            return Ok(running.clone());
        }
        if MIXES.lock().iter().any(|known| known == bin) {
            return Err(Unavailable::Mixes);
        }
        let running = Running::start(shared, bin, engine).map_err(Unavailable::Failed)?;
        // Chromium is known to keep them apart (a test holds it to that);
        // other engines are asked.
        if *engine != Engine::Chromium && !running.contexts_are_apart() {
            if shared.scan.run().stop.load(Ordering::SeqCst) {
                return Err(Unavailable::Failed(CdpError::Stopped.to_string()));
            }
            MIXES.lock().push(bin.to_path_buf());
            return Err(Unavailable::Mixes);
        }
        let running = Arc::new(running);
        held.running.push(running.clone());
        Ok(running)
    }
}

impl Drop for Hold {
    fn drop(&mut self) {
        let mut held = self.0.lock();
        held.holders -= 1;
        let ended = (held.holders == 0).then(|| std::mem::take(&mut held.running));
        drop(held);
        drop(ended);
    }
}

/// A started browser. Dropping it ends the process and what it started.
pub struct Running {
    engine: Engine,
    browser: Mutex<DrivenBrowser>,
    /// The browser's own DevTools address.
    endpoint: String,
    /// Ends the thread the process belongs to, after the process.
    _owner: Sender<()>,
}

impl Running {
    fn start(shared: &Shared, bin: &Path, engine: &Engine) -> Result<Running, String> {
        let began = Instant::now();
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .map_err(|e| e.to_string())?
            .port();
        let profile = driven_browser::profile(driven_browser::Kind::Crawl, port);
        let mut cmd = webprobe_support::program::command(bin);
        webprobe_support::child_env::restore(&mut cmd);
        match engine {
            Engine::Obscura { any_certificate } => {
                cmd.args(obscura_args(port, &profile, NO_PROXY, *any_certificate));
            }
            Engine::Chromium => {
                // The pages of the target load in this browser: it keeps its
                // sandbox unless that cannot work here (browser_sandbox).
                cmd.args(webprobe_support::browser_sandbox::args_for(bin));
                cmd.args(FLAGS);
                cmd.args([
                    &format!("--proxy-server={NO_PROXY}"),
                    &format!("--proxy-bypass-list={NO_BYPASS}"),
                    &format!("--remote-debugging-port={port}"),
                    &format!("--user-data-dir={}", profile.display()),
                    "about:blank",
                ]);
            }
        }
        // The process ends with the thread that started it (Linux), and a
        // crawl's worker ends before other crawls do: it gets its own.
        let (owner, ended) = channel::<()>();
        let (started, browser) = channel();
        webprobe_support::util::spawn_contained("crawl-browser", move || {
            let _ = started.send(DrivenBrowser::start(cmd, profile));
            let _ = ended.recv();
        });
        let browser = browser
            .recv()
            .map_err(|_| "browser start: no thread".to_string())?
            .map_err(|e| format!("browser start: {e}"))?;
        let mut running = Running {
            engine: engine.clone(),
            browser: Mutex::new(browser),
            endpoint: String::new(),
            _owner: owner,
        };
        while running.endpoint.is_empty() {
            if shared.scan.run().stop.load(Ordering::SeqCst) {
                return Err(CdpError::Stopped.to_string());
            }
            if !running.is_running() || began.elapsed() > START {
                return Err("browser DevTools endpoint did not come up".into());
            }
            let answer = http_get_local(port, "/json/version")
                .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok());
            match answer
                .as_ref()
                .and_then(|v| v["webSocketDebuggerUrl"].as_str())
            {
                Some(url) => running.endpoint = url.to_string(),
                None => std::thread::sleep(Duration::from_millis(20)),
            }
        }
        shared.event(
            webprobe_support::diagnostics::Level::Info,
            "crawl.browser.started",
            "Browser crawl: browser started",
            &[webprobe_support::diagnostics::Field::Count(
                "milliseconds",
                began.elapsed().as_millis() as u64,
            )],
        );
        Ok(running)
    }

    pub fn is_running(&self) -> bool {
        self.browser.lock().is_running()
    }

    /// An empty page in a new context whose requests go to the proxy on
    /// `proxy_port`. The context goes when the connection is closed.
    pub(crate) fn tab(&self, proxy_port: u16) -> Result<Tab, CdpError> {
        let mut cdp = Cdp::connect(&self.endpoint)?;
        let context = cdp.call(
            "Target.createBrowserContext",
            json!({
                "disposeOnDetach": true,
                "proxyServer": format!("http://127.0.0.1:{proxy_port}"),
                "proxyBypassList": NO_BYPASS,
            }),
        )?;
        let context = context["browserContextId"]
            .as_str()
            .ok_or_else(|| CdpError::Protocol("no browserContextId".into()))?
            .to_string();
        // A window of its own: a page behind another one is not drawn.
        cdp.attach_page(json!({
            "url": "about:blank",
            "browserContextId": context,
            "newWindow": true,
            "width": 1280,
            "height": 800,
        }))?;
        Ok(Tab { cdp, context })
    }

    /// Whether a context keeps its cookies and storage from the next one, and
    /// sends its requests to the proxy it was given: asked of the browser with
    /// a page of our own.
    fn contexts_are_apart(&self) -> bool {
        const PAGE: &str = "http://context.invalid/";
        const LEAVE: &str =
            "document.cookie = 'mark=1; path=/'; localStorage.setItem('mark', '1');";
        const LOOK: &str = "document.cookie + '|' + localStorage.getItem('mark')";
        let visit = |leave: &str| -> Option<(Tab, String)> {
            let proxy = OwnPage::serve().ok()?;
            let mut tab = self.tab(proxy.port).ok()?;
            tab.cdp.call("Page.enable", json!({})).ok()?;
            tab.cdp.call("Page.navigate", json!({"url": PAGE})).ok()?;
            tab.cdp.settle(2500, true);
            let asked = json!({
                "expression": format!("{leave}{LOOK}"),
                "returnByValue": true,
            });
            let answer = tab.cdp.call("Runtime.evaluate", asked).ok()?;
            let found = answer.pointer("/result/value")?.as_str()?.to_string();
            (proxy.asked.load(Ordering::SeqCst) > 0).then_some((tab, found))
        };
        // The first context stays open meanwhile, as another crawl's would.
        let Some((_first, left)) = visit(LEAVE) else {
            return false;
        };
        let next = visit("").map(|(_, found)| found);
        left == "mark=1|1" && next.as_deref() == Some("|null")
    }

    #[cfg(test)]
    pub(crate) fn pid(&self) -> u32 {
        self.browser.lock().id()
    }
}

/// A proxy that answers every request with an empty page of its own.
struct OwnPage {
    port: u16,
    asked: Arc<AtomicUsize>,
    done: Arc<AtomicBool>,
}

impl OwnPage {
    fn serve() -> std::io::Result<OwnPage> {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let own = OwnPage {
            port: listener.local_addr()?.port(),
            asked: Default::default(),
            done: Default::default(),
        };
        let (asked, done) = (own.asked.clone(), own.done.clone());
        webprobe_support::util::spawn_contained("crawl-browser-check", move || {
            for client in listener.incoming() {
                if done.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(mut client) = client else { continue };
                let _ = client.set_read_timeout(Some(Duration::from_millis(500)));
                // A connection opened in advance sends nothing.
                if client.read(&mut [0; 4096]).is_ok_and(|n| n > 0) {
                    asked.fetch_add(1, Ordering::SeqCst);
                    let _ = client.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 6\r\nConnection: close\r\n\r\n<html>",
                    );
                }
            }
        });
        Ok(own)
    }
}

impl Drop for OwnPage {
    fn drop(&mut self) {
        self.done.store(true, Ordering::SeqCst);
        // Wake the blocking accept.
        let _ = std::net::TcpStream::connect(("127.0.0.1", self.port));
    }
}

/// How Obscura is started, for one crawl or for all.
pub(crate) fn obscura_args(
    port: u16,
    profile: &Path,
    proxy: &str,
    any_certificate: bool,
) -> Vec<String> {
    // Never --stealth (it fakes the fingerprint and blocks trackers); private
    // targets need --allow-private-network.
    let mut args: Vec<String> = [
        "serve",
        "--host",
        "127.0.0.1",
        "--port",
        &port.to_string(),
        "--allow-private-network",
        "--quiet",
        "--storage-dir",
        &profile.display().to_string(),
        "--proxy",
        proxy,
    ]
    .map(str::to_string)
    .into();
    // The WebProbe build of Obscura (third_party/obscura) accepts the
    // self-signed and internal-CA certificates test targets present, as
    // Chromium does with --ignore-certificate-errors; upstream refuses them.
    if any_certificate {
        args.push("--ignore-certificate-errors".into());
    }
    args
}

/// A crawl's page and the conversation with it.
pub(crate) struct Tab {
    pub cdp: Cdp,
    context: String,
}

impl Drop for Tab {
    fn drop(&mut self) {
        // Told, not only cut off: the proxy waits for the connections of the
        // context to end.
        self.cdp.leave_context(&self.context);
    }
}

const FLAGS: &[&str] = &[
    "--headless=new",
    "--disable-gpu",
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-background-networking",
    "--disable-component-update",
    "--disable-sync",
    "--disable-default-apps",
    "--disable-extensions",
    "--disable-domain-reliability",
    "--disable-client-side-phishing-detection",
    "--disable-features=Translate,OptimizationHints,MediaRouter,AutofillServerCommunication,CertificateTransparencyComponentUpdater,SafeBrowsing",
    "--metrics-recording-only",
    "--ignore-certificate-errors",
    // Several pages at work at once: none is slowed down as being in the
    // background.
    "--disable-background-timer-throttling",
    "--disable-backgrounding-occluded-windows",
    "--disable-renderer-backgrounding",
    // A desktop-sized page: sites lay out for it, and the live view's
    // pictures (#1665) are readable.
    "--window-size=1280,800",
    // #1828: everything goes through the proxy, a loopback target too, and
    // what would go round it (WebRTC) stays in.
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
    "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crawl::{SeenRequest, browser_crawl};
    use std::io::{Read, Write};

    /// Each request's first line and body, in the order they came.
    type Log = Arc<Mutex<Vec<String>>>;

    /// A site on a loopback port. `page` gives the body for a first line.
    fn site(page: impl Fn(&str) -> String + Send + Sync + 'static) -> (String, Log) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let (log, page) = (Log::default(), Arc::new(page));
        let seen = log.clone();
        std::thread::spawn(move || {
            for mut client in listener.incoming().flatten() {
                let (page, log) = (page.clone(), log.clone());
                std::thread::spawn(move || {
                    let mut buf = [0; 8192];
                    let n = client.read(&mut buf).unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    let request = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let first = request.lines().next().unwrap_or("").to_string();
                    log.lock().push(first.clone());
                    let body = page(&first);
                    let _ = client.write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    );
                });
            }
        });
        (origin, seen)
    }

    fn shared_with_chromium() -> Option<Arc<Shared>> {
        webprobe_support::paths::chromium().ok()?;
        let shared = Shared::in_memory();
        // Not the automatic choice, which may be Obscura.
        crate::scan_config::shared_config(&shared)
            .lock()
            .crawl
            .engine = "Chromium".into();
        Some(shared)
    }

    fn pid(shared: &Shared) -> Option<u32> {
        let slot: CrawlBrowser = shared.tool_state.get_or_insert();
        let held = slot.lock();
        held.running.first().map(|r| r.pid())
    }

    fn started(shared: &Shared) -> usize {
        let events = shared.events.lock();
        (events.iter())
            .filter(|e| e.contains("crawl.browser.started"))
            .count()
    }

    fn paths(seen: &[SeenRequest]) -> Vec<String> {
        let path = |r: &SeenRequest| r.url.splitn(4, '/').nth(3).unwrap_or("").to_string();
        let mut paths: Vec<String> = seen.iter().map(path).collect();
        paths.sort();
        paths.dedup();
        paths
    }

    /// What Obscura is asked before it is shared; the browser WebProbe trusts
    /// without asking has to pass it as well.
    #[test]
    fn chromium_keeps_contexts_apart_against_live_browser() {
        let Some(shared) = shared_with_chromium() else {
            return;
        };
        let bin = webprobe_support::paths::chromium().unwrap();
        let running = Running::start(&shared, &bin, &Engine::Chromium).unwrap();
        assert!(running.contexts_are_apart());
    }

    /// Two start URLs of one site, one after the other and at the same time:
    /// neither has what the other left in the browser, and one browser did
    /// all of it.
    #[test]
    fn start_urls_share_the_browser_and_not_the_session_against_live_browser() {
        let Some(shared) = shared_with_chromium() else {
            return;
        };
        let (origin, log) = site(|first| {
            if first.contains("/told") {
                return String::new();
            }
            "<script>const had = document.cookie + '-' + localStorage.getItem('mark');\
             document.cookie = 'mark=1; path=/'; localStorage.setItem('mark', '1');\
             fetch('/told?had=' + encodeURIComponent(had));</script>"
                .into()
        });
        let held = hold(&shared);
        browser_crawl(&shared, &format!("{origin}/one")).unwrap();
        let first = pid(&shared).unwrap();
        browser_crawl(&shared, &format!("{origin}/two")).unwrap();
        std::thread::scope(|scope| {
            for n in 0..3 {
                let url = format!("{origin}/beside{n}");
                let shared = &shared;
                scope.spawn(move || browser_crawl(shared, &url).unwrap());
            }
        });
        assert_eq!((pid(&shared), started(&shared)), (Some(first), 1));
        let told: Vec<String> = (log.lock().iter())
            .filter(|l| l.contains("/told"))
            .cloned()
            .collect();
        assert_eq!(told.len(), 5, "{told:?}");
        for line in &told {
            assert!(line.contains("had=-null"), "{line}");
        }
        drop(held);
        assert!(!webprobe_support::util::process_exists(first));
    }

    /// The browser is killed while a page loads: the start URL is crawled
    /// again in a new one, and once only.
    #[test]
    fn a_browser_that_dies_is_replaced_once_against_live_browser() {
        let Some(shared) = shared_with_chromium() else {
            return;
        };
        for deaths in [1, 2] {
            let left = Arc::new(AtomicUsize::new(deaths));
            let scan = shared.clone();
            let (origin, _) = site(move |first| {
                let dies = first.contains("/next")
                    && left
                        .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                        .is_ok();
                if dies && let Some(pid) = pid(&scan) {
                    webprobe_support::util::kill_process_tree(pid, None, Duration::from_secs(1));
                }
                "<a href=/next>next</a>".into()
            });
            let before = started(&shared);
            let began = Instant::now();
            let crawled = browser_crawl(&shared, &format!("{origin}/"));
            assert_eq!(started(&shared) - before, 2, "{deaths} deaths");
            assert!(began.elapsed() < Duration::from_secs(25), "no long wait");
            if deaths == 1 {
                assert!(paths(&crawled.unwrap()).contains(&"next".to_string()));
            }
        }
    }

    #[test]
    fn a_stop_ends_the_crawl_and_the_browser_against_live_browser() {
        let Some(shared) = shared_with_chromium() else {
            return;
        };
        let scan = shared.clone();
        let running = Arc::new(Mutex::new(None));
        let noted = running.clone();
        let (origin, log) = site(move |first| {
            if first.contains("/2") {
                *noted.lock() = pid(&scan);
                scan.scan.run().stop.store(true, Ordering::SeqCst);
            }
            "<a href=/2>2</a><a href=/3>3</a><a href=/4>4</a>".into()
        });
        let held = hold(&shared);
        let began = Instant::now();
        let _ = browser_crawl(&shared, &format!("{origin}/"));
        assert!(began.elapsed() < Duration::from_secs(20));
        assert!(!log.lock().iter().any(|l| l.contains("/4")), "{log:?}");
        drop(held);
        let pid_then = running.lock().expect("the browser asked for the page");
        assert!(!webprobe_support::util::process_exists(pid_then));
        assert_eq!(pid(&shared), None);
    }
}
