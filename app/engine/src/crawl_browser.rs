//! The browser of the browser crawls: one process, started when the first
//! crawl needs it and shared by all of them (#2162). Starting a browser takes
//! longer than most pages do, and each start URL used to start its own.
//!
//! This is the process alone. A crawl opens a page in it with
//! [`context`], in a browser context of its own, so its cookies, storage and
//! cache are no other crawl's. All of its requests go to the proxy it names
//! (`crawl_confine.rs`); the browser by itself has none that answers. The
//! process ends when nobody holds it any more ([`hold`]).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{Sender, channel};
use std::time::{Duration, Instant};

use serde_json::json;
use webprobe_support::driven_browser::{self, DrivenBrowser};
use webprobe_support::sync::Mutex;

use crate::cdp::{CdpError, http_get_local};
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
    /// Browsers that could not be shared since the first holder came.
    not_shared: Vec<PathBuf>,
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
    /// It cannot be started without a proxy that answers, or its contexts are
    /// not known to be apart from each other: a crawl needs a browser of its
    /// own.
    NotShared,
    Failed(StartError),
}

/// Why a crawl has no page.
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error("browser start: {0}")]
    Start(#[from] std::io::Error),
    #[error("browser DevTools endpoint did not come up")]
    NoAnswer,
    #[error(transparent)]
    DevTools(#[from] CdpError),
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
    /// Crawls that ask at once wait for the one that starts it. `apart` asks
    /// a new one whether its contexts keep their cookies, storage and
    /// proxies to themselves; `None` when that could not be found out.
    pub fn browser(
        &self,
        shared: &Shared,
        bin: &Path,
        engine: &Engine,
        apart: impl FnOnce(&Running) -> Option<bool>,
    ) -> Result<Arc<Running>, Unavailable> {
        static MIXES: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
        let mut held = self.0.lock();
        held.running.retain(|r| r.is_running());
        if let Some(running) = held.running.iter().find(|r| r.engine == *engine) {
            return Ok(running.clone());
        }
        let known = |list: &[PathBuf]| list.iter().any(|known| known == bin);
        if known(&held.not_shared) || known(&MIXES.lock()) {
            return Err(Unavailable::NotShared);
        }
        let stopped = || shared.scan.run().stop.load(Ordering::SeqCst);
        let running = match Running::start(shared, bin, engine) {
            Ok(running) => running,
            Err(why) if *engine == Engine::Chromium || stopped() => {
                return Err(Unavailable::Failed(why));
            }
            Err(_) => {
                held.not_shared.push(bin.to_path_buf());
                return Err(Unavailable::NotShared);
            }
        };
        // Chromium is known to keep them apart (a test holds it to that);
        // other engines are asked.
        if *engine != Engine::Chromium {
            match apart(&running) {
                Some(true) => {}
                _ if stopped() => return Err(Unavailable::Failed(CdpError::Stopped.into())),
                Some(false) => {
                    MIXES.lock().push(bin.to_path_buf());
                    return Err(Unavailable::NotShared);
                }
                None => {
                    held.not_shared.push(bin.to_path_buf());
                    return Err(Unavailable::NotShared);
                }
            }
        }
        let running = Arc::new(running);
        held.running.push(running.clone());
        Ok(running)
    }

    /// End the shared browser of `engine`, which no later crawl is expected
    /// to ask for. One that does gets a new one.
    pub fn end(&self, engine: &Engine) {
        let mut held = self.0.lock();
        let (ended, kept) = std::mem::take(&mut held.running)
            .into_iter()
            .partition::<Vec<_>, _>(|r| r.engine == *engine);
        held.running = kept;
        drop(held);
        drop(ended);
    }

    /// `lost` has ended or answers no more: the next crawl gets another.
    /// Crawls that are still in it keep it.
    pub fn forget(&self, lost: &Arc<Running>) {
        self.0.lock().running.retain(|r| !Arc::ptr_eq(r, lost));
    }
}

#[cfg(test)]
impl Hold {
    /// The main processes of the browsers that run.
    pub fn pids(&self) -> Vec<u32> {
        let held = self.0.lock();
        held.running.iter().map(|r| r.browser.lock().id()).collect()
    }
}

impl Drop for Hold {
    fn drop(&mut self) {
        let mut held = self.0.lock();
        held.holders -= 1;
        let ended = (held.holders == 0).then(|| {
            held.not_shared.clear();
            std::mem::take(&mut held.running)
        });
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
    pub fn start(shared: &Shared, bin: &Path, engine: &Engine) -> Result<Running, StartError> {
        // Another program can take the free port before the browser listens
        // on it: such a browser never answers, one on another port does.
        match Self::start_once(shared, bin, engine) {
            Err(StartError::NoAnswer) => Self::start_once(shared, bin, engine),
            started => started,
        }
    }

    fn start_once(shared: &Shared, bin: &Path, engine: &Engine) -> Result<Running, StartError> {
        let began = Instant::now();
        let port = free_port()?;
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
        let (browser, owner) = start_owned("crawl-browser", cmd, profile)?;
        let mut running = Running {
            engine: engine.clone(),
            browser: Mutex::new(browser),
            endpoint: String::new(),
            _owner: owner,
        };
        running.endpoint = devtools_address(shared, port, || running.is_running())?;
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

    /// The browser's own DevTools address.
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }
}

/// Start a browser that several threads use. The process ends with the thread
/// that started it (Linux), and a worker ends before the others do: the
/// browser gets a thread of its own, which ends with the sender.
pub(crate) fn start_owned(
    thread: &'static str,
    cmd: std::process::Command,
    profile: PathBuf,
) -> std::io::Result<(DrivenBrowser, Sender<()>)> {
    let (owner, ended) = channel::<()>();
    let (started, browser) = channel();
    webprobe_support::util::spawn_contained(thread, move || {
        let _ = started.send(DrivenBrowser::start(cmd, profile));
        let _ = ended.recv();
    });
    let browser = browser.recv().map_err(std::io::Error::other)??;
    Ok((browser, owner))
}

/// A port of the loopback address that is free now.
pub(crate) fn free_port() -> std::io::Result<u16> {
    Ok(std::net::TcpListener::bind("127.0.0.1:0")?
        .local_addr()?
        .port())
}

/// The DevTools address of the browser that was started on `port`, once it
/// answers; not waited for when it ended or the scan was stopped.
pub(crate) fn devtools_address(
    shared: &Shared,
    port: u16,
    is_running: impl Fn() -> bool,
) -> Result<String, StartError> {
    let began = Instant::now();
    while is_running() && began.elapsed() < START {
        if shared.scan.run().stop.load(Ordering::SeqCst) {
            return Err(CdpError::Stopped.into());
        }
        let answer = http_get_local(port, "/json/version")
            .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok());
        match answer
            .as_ref()
            .and_then(|v| v["webSocketDebuggerUrl"].as_str())
        {
            Some(url) => return Ok(url.to_string()),
            None => std::thread::sleep(Duration::from_millis(20)),
        }
    }
    Err(StartError::NoAnswer)
}

/// What a new context is asked for: its requests go to the proxy on
/// `proxy_port`, and it goes when the connection that made it is closed.
pub(crate) fn context(proxy_port: u16) -> serde_json::Value {
    json!({
        "disposeOnDetach": true,
        "proxyServer": format!("http://127.0.0.1:{proxy_port}"),
        "proxyBypassList": NO_BYPASS,
    })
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
