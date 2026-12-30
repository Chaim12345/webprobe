//! The browser of the DOM checks: one process for the pages of a host that
//! are tested at the same time (#2197). Each page used to start its own,
//! which took longer than watching the page.
//!
//! A page gets a browser context of its own, so its cookies, storage and
//! cache are no other page's, and the context goes when its connection is
//! closed. The process belongs to one host because its limits do: DNS
//! answers for that host only, and everything else runs into a loopback port
//! where nothing listens. It ends with the last page that uses it.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Weak};
use std::time::Instant;

use webprobe_support::driven_browser::{self, DrivenBrowser};
use webprobe_support::io_traits::DeadPort;
use webprobe_support::sync::Mutex;

use crate::cdp::CdpError;
use crate::crawl_browser::{StartError, devtools_address, free_port, start_owned};
use crate::net::Shared;

/// Why a DOM probe could not run or finish. The text is what the scan log
/// and the DOM record show.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DomProbeError {
    #[error("DOM run probe budget spent")]
    BudgetSpent,
    #[error("scan stopped while waiting for a DOM browser slot")]
    StoppedWaitingForBrowser,
    #[error("scan stopped")]
    Stopped,
    #[error("scan stopped before stored submission")]
    StoppedBeforeStored,
    #[error("scan stopped before navigation")]
    StoppedBeforeNavigation,
    /// No browser binary (the text of the lookup error).
    #[error("{0}")]
    Binary(String),
    /// A loopback port for the browser could not be reserved.
    #[error("{0}")]
    Port(String),
    #[error("browser start: {0}")]
    BrowserStart(String),
    #[error("browser DevTools endpoint did not come up")]
    NoEndpoint,
    #[error("invalid DOM origin")]
    InvalidOrigin,
    #[error(transparent)]
    Cdp(#[from] CdpError),
    /// The caller's stored-variant sender failed (its text).
    #[error("{0}")]
    Submit(String),
}

impl DomProbeError {
    /// The browser ended under the page, which says nothing about the page.
    pub fn browser_ended(&self) -> bool {
        matches!(
            self,
            DomProbeError::Cdp(CdpError::Ended | CdpError::Send(_))
        )
    }
}

/// Callers that carry the error as text keep working with `?`.
impl From<DomProbeError> for String {
    fn from(error: DomProbeError) -> String {
        error.to_string()
    }
}

type ByHost = HashMap<(PathBuf, String), Weak<DomBrowser>>;

crate::net::tool_slot!(
    /// The browsers that run now, by program and host.
    DomBrowsers(Mutex<ByHost>)
);

pub(crate) struct DomBrowser {
    browser: Mutex<DrivenBrowser>,
    endpoint: String,
    /// Kept until the browser has ended, so that nobody else gets the port.
    _dead_proxy: DeadPort,
    /// Ends the thread the process belongs to, after the process.
    _owner: Sender<()>,
}

impl DomBrowser {
    /// The browser for the pages of `host`, started when there is none.
    /// Pages that ask at once wait for the one that starts it.
    pub(crate) fn of(
        shared: &Shared,
        bin: &Path,
        host: &str,
    ) -> Result<Arc<DomBrowser>, DomProbeError> {
        let slot: DomBrowsers = shared.tool_state.get_or_insert();
        let mut browsers = slot.lock();
        browsers.retain(|_, browser| browser.strong_count() > 0);
        let key = (bin.to_path_buf(), host.to_string());
        if let Some(browser) = browsers.get(&key).and_then(Weak::upgrade)
            && browser.is_running()
        {
            return Ok(browser);
        }
        // Another program can take the free port before the browser listens
        // on it: such a browser never answers, one on another port does.
        let started = match Self::start(shared, bin, host) {
            Err(DomProbeError::NoEndpoint) => Self::start(shared, bin, host),
            started => started,
        };
        let browser = Arc::new(started?);
        browsers.insert(key, Arc::downgrade(&browser));
        Ok(browser)
    }

    fn start(shared: &Shared, bin: &Path, host: &str) -> Result<DomBrowser, DomProbeError> {
        let began = Instant::now();
        let port = free_port().map_err(|e| DomProbeError::Port(e.to_string()))?;
        let dead_proxy = DeadPort::reserve().map_err(|e| DomProbeError::Port(e.to_string()))?;
        let profile = driven_browser::profile(driven_browser::Kind::DomProbe, port);
        let mut cmd = webprobe_support::program::command(bin);
        webprobe_support::child_env::restore(&mut cmd);
        cmd.args(webprobe_support::browser_sandbox::args_for(bin));
        cmd.args(args(dead_proxy.port(), host, port, &profile));
        let (browser, owner) = start_owned("dom-browser", cmd, profile)
            .map_err(|e| DomProbeError::BrowserStart(e.to_string()))?;
        let mut browser = DomBrowser {
            browser: Mutex::new(browser),
            endpoint: String::new(),
            _dead_proxy: dead_proxy,
            _owner: owner,
        };
        let address = devtools_address(shared, port, || browser.is_running());
        browser.endpoint = address.map_err(|why| match why {
            StartError::DevTools(CdpError::Stopped) => DomProbeError::Stopped,
            StartError::NoAnswer => DomProbeError::NoEndpoint,
            why => DomProbeError::BrowserStart(why.to_string()),
        })?;
        shared.event(
            webprobe_support::diagnostics::Level::Info,
            "scan.dom_browser.started",
            "Scanner: browser of the DOM checks started",
            &[webprobe_support::diagnostics::Field::Count(
                "milliseconds",
                began.elapsed().as_millis() as u64,
            )],
        );
        Ok(browser)
    }

    pub(crate) fn is_running(&self) -> bool {
        self.browser.lock().is_running()
    }

    #[cfg(test)]
    pub(crate) fn end(&self) {
        let pid = self.browser.lock().id();
        webprobe_support::util::kill_process_tree(pid, None, std::time::Duration::from_secs(2));
        // Windows ends it a little later.
        let until = Instant::now() + std::time::Duration::from_secs(10);
        while self.is_running() && Instant::now() < until {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    /// The browser's own DevTools address.
    pub(crate) fn endpoint(&self) -> &str {
        &self.endpoint
    }
}

/// No route out. Every connection of Chromium's network stack must cross a
/// loopback port nothing listens on (the page's own requests are answered
/// through the scanner by Fetch interception and never reach it), and DNS
/// answers only for the target host.
///
/// `<-loopback>` matters: Chromium skips the proxy for loopback addresses
/// unless told otherwise, so without it whatever goes round the
/// interception (a preconnect, a background service) could still reach
/// services on this machine.
fn args(dead_proxy: u16, host: &str, debug_port: u16, profile: &Path) -> Vec<String> {
    let mut args: Vec<String> = [
        "--headless=new",
        "--disable-gpu",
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
        "--dns-prefetch-disable",
        "--no-pings",
        "--disable-features=Translate,OptimizationHints,MediaRouter,AutofillServerCommunication,CertificateTransparencyComponentUpdater,SafeBrowsing",
        "--metrics-recording-only",
        "--ignore-certificate-errors",
        // Several pages at work at once: none is slowed down as being in
        // the background.
        "--disable-background-timer-throttling",
        "--disable-backgrounding-occluded-windows",
        "--disable-renderer-backgrounding",
        "--proxy-bypass-list=<-loopback>",
    ]
    .map(str::to_string)
    .into();
    args.push(format!("--proxy-server=http://127.0.0.1:{dead_proxy}"));
    args.push(format!(
        "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE {host}"
    ));
    args.push(format!("--remote-debugging-port={debug_port}"));
    args.push(format!("--user-data-dir={}", profile.display()));
    args.push("about:blank".into());
    args
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #1777: the browser sends loopback traffic to the dead proxy too.
    /// Chromium skips a proxy for loopback addresses unless the bypass list
    /// says `<-loopback>`.
    #[test]
    fn the_browser_has_no_direct_route_to_loopback() {
        let args = args(4321, "target.example", 9222, Path::new("/p"));
        let has = |a: &str| args.iter().any(|x| x == a);
        assert!(has("--proxy-server=http://127.0.0.1:4321"), "{args:?}");
        assert!(has("--proxy-bypass-list=<-loopback>"), "{args:?}");
        assert!(
            has("--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE target.example"),
            "{args:?}"
        );
        assert_eq!(args.last().map(String::as_str), Some("about:blank"));
    }
}
