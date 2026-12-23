//! What a stored page can and cannot do while it is drawn. The tests that
//! need a real browser return early when none is installed, as the crawl's
//! do; the ones on the guards themselves talk to a stand-in for DevTools.

use std::io::ErrorKind::WouldBlock;
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use serde_json::{Value, json};
use webprobe_support::browser_sandbox::Off;
use webprobe_support::sync::Mutex;
use webprobe_support::util;

use super::browser::{Guard, Link, Verdict};
use super::recorded::testing::row;
use super::recorded::{Index, Lookup, Nothing};
use super::*;
use crate::net::Shared;

fn no_stop() -> Arc<AtomicBool> {
    Arc::new(AtomicBool::new(false))
}

fn page(response: impl Into<Vec<u8>>) -> Page {
    Page {
        response: response.into(),
        url: Some("http://shop.test/a/b.html".into()),
        at: None,
        history: None,
        scripts: false,
        width: 640,
        max_side: MAX_SIDE,
    }
}

/// A complete HTML response with `extra` header lines (each ending in CRLF).
fn html(extra: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n{extra}Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

/// Time enough on a machine busy with other tests.
const PATIENT: Limits = Limits {
    start: Duration::from_secs(60),
    page: Duration::from_secs(30),
    load: Duration::from_secs(20),
    dispose: Duration::from_secs(10),
};

pub(super) fn patient() -> Setup {
    Setup {
        limits: PATIENT,
        ..Setup::default()
    }
}

/// Test pages may run scripts without the browser's sandbox (CI, root).
fn trusted() -> Setup {
    Setup {
        trust_scripts: true,
        ..patient()
    }
}

/// The turn to run a browser, or None where there is none to run. One at a
/// time: this lock sees to it within a process, and the `browser` group in
/// .config/nextest.toml between nextest's. A browser shared by the tests
/// would outlive them, since nothing in a static is dropped.
fn browser_turn() -> Option<webprobe_support::sync::MutexGuard<'static, ()>> {
    static TURN: Mutex<()> = Mutex::new(());
    crate::crawl::chromium_binary()
        .is_some()
        .then(|| TURN.lock())
}

// ---- what is given to the browser ----

#[test]
fn a_page_keeps_only_the_headers_that_change_how_it_looks() {
    let response = html(
        "Set-Cookie: a=1\r\nRefresh: 0;url=/x\r\nLink: </x>; rel=preload\r\nReport-To: {}\r\n\
         NEL: {}\r\nReferrer-Policy: no-referrer\r\n\
         Content-Security-Policy: img-src 'self'; report-uri http://r.test/; report-to g\r\n",
        "<p>x",
    );
    let doc = document(&page(response)).unwrap();
    let names: Vec<&str> = doc.headers.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        names,
        [
            "Content-Type",
            "Referrer-Policy",
            "Content-Security-Policy",
            "Content-Security-Policy"
        ]
    );
    assert_eq!(doc.headers[2].1, "img-src 'self'");
    assert!(doc.headers[3].1.starts_with("sandbox; script-src 'none'"));
    assert_eq!(doc.body, b"<p>x");
}

#[test]
fn reports_are_taken_out_of_every_policy_in_a_list() {
    assert_eq!(
        without_reports("default-src *; Report-URI /r, report-to g, img-src 'none';"),
        "default-src *, img-src 'none'"
    );
}

#[test]
fn a_page_runs_scripts_only_when_asked_and_always_in_a_sandbox() {
    assert!(policy(false).contains("script-src 'none'"));
    assert!(!policy(false).contains("allow-scripts"));
    assert!(policy(true).starts_with("sandbox allow-scripts;"));
    for policy in [policy(false), policy(true)] {
        assert!(!policy.contains("allow-same-origin"), "{policy}");
        assert!(policy.contains("frame-src 'none'"), "{policy}");
        assert!(!policy.contains("ws"), "{policy}");
    }
}

#[test]
fn a_response_that_was_cut_short_is_not_drawn() {
    let short = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 99\r\n\r\n<p>x";
    assert_eq!(document(&page(short)).unwrap_err(), RenderError::Truncated);
    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\n\r\n";
    assert_eq!(
        document(&page(format!("{head}5\r\n<p>"))).unwrap_err(),
        RenderError::Truncated
    );
    let whole = document(&page(format!("{head}4\r\n<p>x\r\n0\r\n\r\n"))).unwrap();
    assert_eq!(whole.body, b"<p>x");
    // Stored with its chunks already joined.
    let joined = document(&page(format!("{head}<p>joined"))).unwrap();
    assert_eq!(joined.body, b"<p>joined");
}

#[test]
fn what_is_not_a_page_is_refused_with_its_reason() {
    let of = |response: &str| document(&page(response)).unwrap_err();
    assert_eq!(
        of("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}"),
        RenderError::NotAPage
    );
    assert_eq!(
        of("HTTP/1.1 204 No Content\r\nContent-Type: text/html\r\n\r\n"),
        RenderError::Empty
    );
    let big = html("", &"x".repeat(MAX_BODY + 1));
    assert_eq!(of(&big), RenderError::TooLarge);
    assert!(is_page(html("", "<p>x").as_bytes()));
    assert!(is_page(
        b"HTTP/1.1 200 OK\r\nContent-Type: image/svg+xml\r\n\r\n<svg/>"
    ));
    assert!(!is_page(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/css\r\n\r\na{}"
    ));
}

#[test]
fn a_page_without_a_web_address_gets_one_that_leads_nowhere() {
    let mut p = page(html("", "<p>x"));
    p.url = Some("http://shop.test/a#part".into());
    assert_eq!(document(&p).unwrap().url, "http://shop.test/a");
    for url in [None, Some("file:///etc/hostname".to_string())] {
        p.url = url;
        let doc = document(&p).unwrap();
        assert_eq!((doc.url.as_str(), doc.url_known), (NO_URL, false));
    }
}

#[test]
fn a_recorded_file_is_given_whole_decoded_and_open_only_where_it_was() {
    let of = |response: &str, kind| subresource(response.as_bytes(), kind);
    let css = "HTTP/1.1 200 OK\r\nContent-Type: text/css\r\nSet-Cookie: a=1\r\n\
               Content-Length: 3\r\n\r\na{}";
    let (headers, body) = of(css, "Stylesheet").unwrap();
    assert_eq!(
        headers,
        [("Content-Type".to_string(), "text/css".to_string())]
    );
    assert_eq!(body, b"a{}");
    let open = |headers: Vec<(String, String)>| {
        headers
            .iter()
            .any(|(name, value)| name == "Access-Control-Allow-Origin" && value == "*")
    };
    assert!(open(of(css, "Font").unwrap().0), "fonts need it");
    let head = "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin:";
    assert!(open(of(&format!("{head} *\r\n\r\nx"), "Fetch").unwrap().0));
    let other = format!("{head} http://shop.test\r\n\r\nx");
    assert!(!open(of(&other, "Fetch").unwrap().0));
    let short = "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\na{}";
    assert!(of(short, "Stylesheet").is_none(), "cut short");
}

#[test]
fn only_a_get_for_a_file_of_the_page_is_looked_up() {
    let doc = document(&page(html("", "<p>x"))).unwrap();
    let guard = Guard::new(&doc);
    let verdict = |kind: &str, method: &str, url: &str| {
        guard.verdict(&json!({
            "resourceType": kind, "frameId": "f",
            "request": {"url": url, "method": method},
        }))
    };
    let url = "http://shop.test/a.css";
    for kind in [
        "Stylesheet",
        "Image",
        "Font",
        "Script",
        "Media",
        "XHR",
        "Fetch",
    ] {
        assert_eq!(verdict(kind, "GET", url), Verdict::Recorded, "{kind}");
        assert_eq!(
            verdict(kind, "POST", url),
            Verdict::Refuse("BlockedByClient"),
            "{kind}"
        );
        assert_eq!(
            verdict(kind, "GET", "file:///a.css"),
            Verdict::Refuse("BlockedByClient"),
            "{kind}"
        );
    }
    for kind in ["Document", "Ping", "EventSource", "Prefetch", "Other"] {
        assert_eq!(
            verdict(kind, "GET", url),
            Verdict::Refuse("BlockedByClient"),
            "{kind}"
        );
    }
}

// ---- the guards ----

#[test]
fn scripts_are_refused_where_the_browser_has_no_sandbox() {
    for off in [Off::Root, Off::Asked, Off::DoesNotStart] {
        assert_eq!(
            Setup::default().admit(true, Some(off)),
            Err(RenderError::ScriptsNeedSandbox)
        );
        assert_eq!(Setup::default().admit(false, Some(off)), Ok(()));
    }
    assert_eq!(Setup::default().admit(true, None), Ok(()));
}

/// The refusal is the engine's: asking the renderer directly gets it too,
/// and no browser is started for it.
#[test]
fn the_renderer_itself_refuses_scripts_without_a_sandbox() {
    if !scripts_refused() {
        return; // Only root, or the setting, decides without a trial.
    }
    let mut renderer = Renderer::new(no_stop());
    let mut p = page(html("", "<p>x"));
    p.scripts = true;
    assert_eq!(
        renderer.draw(&p, &mut Nothing),
        Err(RenderError::ScriptsNeedSandbox)
    );
    assert!(renderer.browser.is_none());
}

#[test]
fn only_the_first_navigation_of_the_page_is_answered() {
    let doc = document(&page(html("", "<p>x"))).unwrap();
    let mut guard = Guard::new(&doc);
    let held = |kind: &str, frame: &str, url: &str| json!({"resourceType": kind, "frameId": frame, "request": {"url": url}});
    let first = held("Document", "main", "http://shop.test/a/b.html");
    // Before the main frame is known nothing is served.
    assert_eq!(guard.verdict(&first), Verdict::Refuse("BlockedByClient"));
    guard.main_frame = "main".into();
    assert_eq!(guard.verdict(&first), Verdict::Serve);
    guard.served = Some(1);
    assert_eq!(guard.verdict(&first), Verdict::Refuse("Aborted"));
    for (kind, url) in [
        ("Image", "http://shop.test/a.png"),
        ("Fetch", "http://shop.test/a/b.html"),
        ("Image", "file:///etc/hostname"),
        ("Ping", "https://other.test/"),
    ] {
        assert_eq!(
            guard.verdict(&held(kind, "main", url)),
            Verdict::Refuse("BlockedByClient"),
            "{kind} {url}"
        );
    }
    let frame = held("Document", "child", "http://shop.test/");
    assert_eq!(guard.verdict(&frame), Verdict::Refuse("BlockedByClient"));
    let inline = held("Image", "main", "data:image/png;base64,AA==");
    assert_eq!(guard.verdict(&inline), Verdict::Inline);
}

/// A stand-in for the browser: answers every command, `refused` with an
/// error (or not at all when `silent`), and lists what it was sent.
fn devtools(refused: &'static str, silent: bool) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("ws://{}/devtools", listener.local_addr().unwrap());
    let sent = Arc::new(Mutex::new(Vec::new()));
    let log = sent.clone();
    std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut ws = tungstenite::accept(stream).unwrap();
        while let Ok(message) = ws.read() {
            let tungstenite::Message::Text(text) = message else {
                continue;
            };
            let command: Value = serde_json::from_str(text.as_str()).unwrap();
            let method = command["method"].as_str().unwrap().to_string();
            let result = match method.as_str() {
                "Target.createBrowserContext" => json!({"browserContextId": "c"}),
                "Target.createTarget" => json!({"targetId": "t"}),
                "Target.attachToTarget" => json!({"sessionId": "s"}),
                "Page.getFrameTree" => {
                    json!({"frameTree": {"frame": {"id": "f", "loaderId": "l"}}})
                }
                "Page.navigate" => json!({"frameId": "f", "loaderId": "l"}),
                "Page.getLayoutMetrics" => json!({"cssContentSize": {"height": 900}}),
                "Page.captureScreenshot" => json!({"data": util::b64_encode(b"picture")}),
                _ => json!({}),
            };
            let failing = method == refused;
            if method == "Page.navigate" && !failing {
                // The browser holds the navigation and, answered, loads it.
                for event in [
                    json!({"method": "Fetch.requestPaused", "sessionId": "s", "params": {
                        "requestId": "r", "frameId": "f", "resourceType": "Document",
                        "request": {"url": "http://shop.test/", "method": "GET"}}}),
                    json!({"method": "Page.loadEventFired", "sessionId": "s", "params": {}}),
                ] {
                    ws.send(tungstenite::Message::text(event.to_string()))
                        .unwrap();
                }
            }
            log.lock().push(method);
            let answer = if failing && silent {
                continue;
            } else if failing {
                json!({"id": command["id"], "error": {"code": -32601, "message": "not known"}})
            } else {
                json!({"id": command["id"], "result": result})
            };
            if ws
                .send(tungstenite::Message::text(answer.to_string()))
                .is_err()
            {
                return;
            }
        }
    });
    (url, sent)
}

/// Everything that is set before a page is loaded.
const GUARDS: &[&str] = &[
    "Target.createBrowserContext",
    "Browser.setDownloadBehavior",
    "Target.createTarget",
    "Target.attachToTarget",
    "Page.enable",
    "Page.getFrameTree",
    "Network.enable",
    "Target.setAutoAttach",
    "Network.setBypassServiceWorker",
    "Network.setBlockedURLs",
    "Network.emulateNetworkConditions",
    "Emulation.setDeviceMetricsOverride",
    "Emulation.setScriptExecutionDisabled",
    "Page.addScriptToEvaluateOnNewDocument",
    "Fetch.enable",
];

#[test]
fn a_guard_the_browser_refuses_means_the_page_is_never_loaded() {
    let mut p = page(html("", "<p>x"));
    p.scripts = true;
    let doc = document(&p).unwrap();
    for guard in GUARDS {
        let (url, sent) = devtools(guard, false);
        let error = Link::open(&url)
            .unwrap()
            .draw(&p, &doc, &mut Nothing, trusted(), &no_stop())
            .unwrap_err();
        assert!(
            matches!(&error, RenderError::Browser { step, .. } if step == guard),
            "{guard}: {error}"
        );
        assert!(error.to_string().contains(guard), "the reason names it");
        let sent = sent.lock().clone();
        assert!(!sent.contains(&"Page.navigate".to_string()), "{sent:?}");
    }
    // With all of them set, the page is asked for: the list is complete.
    let (url, sent) = devtools("Page.navigate", false);
    let _ = Link::open(&url)
        .unwrap()
        .draw(&p, &doc, &mut Nothing, trusted(), &no_stop());
    let mut expected: Vec<&str> = GUARDS.to_vec();
    expected.push("Page.navigate");
    assert_eq!(*sent.lock(), expected);
}

#[test]
fn a_guard_that_is_never_confirmed_means_the_page_is_never_loaded() {
    let p = page(html("", "<p>x"));
    let doc = document(&p).unwrap();
    let mut setup = patient();
    setup.limits.page = Duration::from_millis(600);
    let (url, sent) = devtools("Fetch.enable", true);
    let error = Link::open(&url)
        .unwrap()
        .draw(&p, &doc, &mut Nothing, setup, &no_stop())
        .unwrap_err();
    assert_eq!(error, RenderError::Timeout("Fetch.enable".into()));
    assert!(!sent.lock().contains(&"Page.navigate".to_string()));
}

#[test]
fn a_browser_slow_to_clear_up_does_not_cost_the_picture() {
    let p = page(html("", "<p>x"));
    let doc = document(&p).unwrap();
    let draw = |refused, silent| {
        let mut setup = patient();
        setup.limits.dispose = Duration::from_millis(300);
        let (url, _) = devtools(refused, silent);
        Link::open(&url)
            .unwrap()
            .draw(&p, &doc, &mut Nothing, setup, &no_stop())
            .expect("the picture was taken")
    };
    for silent in [true, false] {
        let finished = draw("Target.disposeBrowserContext", silent);
        assert_eq!(finished.picture.png, b"picture");
        assert!(!finished.cleared, "the browser is not used again");
    }
    assert!(draw("nothing", false).cleared);
}

// ---- with a real browser ----

/// The product's limits are too long to run into here, so these are tiny:
/// no picture, and no browser left behind.
#[test]
fn a_drawing_that_runs_out_of_time_gives_no_picture() {
    let Some(_turn) = browser_turn() else {
        return;
    };
    let p = page(html("", "<p>x"));
    let mut renderer = Renderer::new(no_stop());
    let mut setup = patient();
    setup.limits.start = Duration::ZERO;
    assert_eq!(
        renderer.draw_with(&p, &mut Nothing, setup),
        Err(RenderError::Timeout("start".into()))
    );
    assert!(renderer.browser.is_none());
    setup = patient();
    setup.limits.page = Duration::ZERO;
    assert!(matches!(
        renderer.draw_with(&p, &mut Nothing, setup),
        Err(RenderError::Timeout(_))
    ));
    assert!(renderer.browser.is_none());
}

/// The network a page must not reach: a TCP and a UDP socket on loopback.
struct Network {
    tcp: TcpListener,
    udp: UdpSocket,
}

impl Network {
    fn new() -> Self {
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        tcp.set_nonblocking(true).unwrap();
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        udp.set_nonblocking(true).unwrap();
        Self { tcp, udp }
    }

    fn at(&self) -> String {
        self.tcp.local_addr().unwrap().to_string()
    }

    /// The connections and packets that arrived since last asked. A
    /// connection waits in the listener's queue, so none is missed.
    fn arrivals(&self) -> usize {
        let mut n = 0;
        loop {
            match self.tcp.accept() {
                Ok(_) => n += 1,
                Err(e) if e.kind() == WouldBlock => break,
                Err(e) => panic!("the loopback server failed: {e}"),
            }
        }
        while self.udp.recv_from(&mut [0; 2048]).is_ok() {
            n += 1;
        }
        n
    }

    /// The control: this same server sees a connection and a packet that
    /// are made. Without it a dead server would pass for a quiet one.
    fn assert_it_can_be_reached(&self) {
        let _open = TcpStream::connect(self.tcp.local_addr().unwrap()).unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        sender
            .send_to(b"x", self.udp.local_addr().unwrap())
            .unwrap();
        // Loopback delivers at once, but not before send returns by contract.
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(
            self.arrivals(),
            2,
            "the loopback server does not see direct traffic, so silence proves nothing"
        );
    }
}

/// How tall the page of [`reaching_out`] is as stored, and once its last
/// script has run.
const QUIET: u32 = 1500;
const RAN: u32 = 3000;

/// A page that tries every way out it has.
fn reaching_out(net: &Network) -> String {
    let at = net.at();
    let udp = net.udp.local_addr().unwrap();
    let body = format!(
        r#"<!doctype html><html><head>
<meta http-equiv="refresh" content="0;url=http://{at}/refresh">
<link rel="dns-prefetch" href="http://{at}/">
<link rel="preconnect" href="http://{at}/">
<link rel="preload" as="image" href="http://{at}/preload">
<link rel="prefetch" href="http://{at}/prefetch">
<link rel="stylesheet" href="http://{at}/sheet.css">
<link rel="icon" href="http://{at}/icon">
<style>@import url("http://{at}/import.css");
@font-face {{ font-family: f; src: url("http://{at}/font"); }}
body {{ margin: 0; font-family: f; background: url("http://{at}/background"); }}</style>
<script type="speculationrules">{{"prerender":[{{"source":"list","urls":["http://{at}/prerender"]}}]}}</script>
<script src="http://{at}/script.js"></script>
</head><body><div id="tall" style="height:{QUIET}px">text
<img src="http://{at}/image" width="1" height="1">
<iframe src="http://{at}/frame" width="1" height="1"></iframe>
<audio src="http://{at}/audio" preload="auto"></audio>
<object data="http://{at}/object" width="1" height="1"></object>
<form id="form" action="http://{at}/form" method="post"><input name="a" value="b"></form></div>
<script>fetch("http://{at}/fetch", {{mode: "no-cors"}}).catch(() => {{}});</script>
<script>navigator.sendBeacon("http://{at}/beacon", "x");</script>
<script>new WebSocket("ws://{at}/socket");</script>
<script>new EventSource("http://{at}/events");</script>
<script>new Worker("http://{at}/worker.js");</script>
<script>navigator.serviceWorker.register("http://{at}/sw.js").catch(() => {{}});</script>
<script>window.open("http://{at}/popup");</script>
<script>const p = new RTCPeerConnection({{iceServers: [{{urls: "stun:{udp}"}}]}});
p.createDataChannel("c"); p.createOffer().then(o => p.setLocalDescription(o));</script>
<script>new WebTransport("https://{at}/transport");</script>
<script>document.getElementById("form").submit();</script>
<script>setTimeout(() => {{ location.href = "http://{at}/away"; }}, 50);</script>
<script>document.getElementById("tall").style.height = "{RAN}px";</script>
</body></html>"#
    );
    html(
        &format!(
            "Refresh: 0;url=http://{at}/header-refresh\r\n\
             Link: <http://{at}/header-preload>; rel=preload; as=image\r\n\
             Report-To: {{\"group\":\"g\",\"max_age\":60,\"endpoints\":[{{\"url\":\"http://{at}/report-to\"}}]}}\r\n\
             NEL: {{\"report_to\":\"g\",\"max_age\":60,\"success_fraction\":1}}\r\n\
             Content-Security-Policy: media-src 'none'; report-uri http://{at}/report; report-to g\r\n"
        ),
        &body,
    )
}

fn draw_reaching_out(scripts: bool) {
    let Some(_turn) = browser_turn() else {
        return;
    };
    let net = Network::new();
    let mut p = page(reaching_out(&net));
    // The page's own origin is the server, so nothing is cross-origin.
    p.url = Some(format!("http://{}/page", net.at()));
    p.scripts = scripts;
    let mut renderer = Renderer::new(no_stop());
    let picture = renderer
        .draw_with(&p, &mut Nothing, trusted())
        .expect("a picture");
    // The page really was the one drawn, and its scripts ran or did not.
    assert_eq!(picture.height, if scripts { RAN } else { QUIET });
    assert!(picture.png.starts_with(b"\x89PNG"));
    drop(renderer);
    assert_eq!(net.arrivals(), 0, "the page reached the network");
    net.assert_it_can_be_reached();
}

#[test]
fn a_drawn_page_reaches_nothing_on_the_network() {
    draw_reaching_out(false);
}

#[test]
fn a_drawn_page_reaches_nothing_with_its_scripts_running_either() {
    draw_reaching_out(true);
}

/// The same page and server, but its style sheet is in the history: it is
/// drawn with it, and still nothing is sent.
#[test]
fn a_recorded_style_sheet_is_used_and_nothing_reaches_the_network() {
    let Some(_turn) = browser_turn() else {
        return;
    };
    const STYLED: u32 = 2200;
    let net = Network::new();
    let shared = Shared::in_memory();
    let mut p = page(reaching_out(&net));
    p.url = Some(format!("http://{}/page", net.at()));
    p.at = Some(100);
    p.history = Some(History::of(&shared));
    let mut renderer = Renderer::new(no_stop());
    let mut draw = |p: &Page| {
        let mut index = Index::default();
        let history = p.history.as_ref().unwrap();
        index.follow(history);
        let mut lookup = Lookup::new(&index, Some(history), p.at);
        renderer
            .draw_with(p, &mut lookup, patient())
            .expect("a picture")
    };
    let without = draw(&p);
    assert_eq!((without.height, without.recorded), (QUIET, 0));
    shared.history.push(row(
        7,
        101,
        &format!("http://{}/sheet.css", net.at()),
        "text/css",
        &format!("#tall {{ height: {STYLED}px !important; background: #0a0 }}"),
    ));
    let with = draw(&p);
    assert_eq!((with.height, with.recorded), (STYLED, 1));
    assert_ne!(with.png, without.png);
    drop(renderer);
    assert_eq!(net.arrivals(), 0, "the page reached the network");
    net.assert_it_can_be_reached();
}

/// The way a tool call goes: from a history item to its picture, through
/// the worker.
#[test]
fn a_history_item_is_drawn_through_the_worker() {
    let Some(_turn) = browser_turn() else {
        return;
    };
    let shared = Shared::in_memory();
    let body = "<link rel=stylesheet href=/s.css><body style='margin:0'><div id=d>x</div>";
    let url = "http://shop.test/page";
    shared.history.push(row(1, 5, url, "text/html", body));
    let css = "#d { height: 1700px }";
    shared
        .history
        .push(row(2, 5, "http://shop.test/s.css", "text/css", css));
    let entry = shared.history.entry(1).unwrap();
    let page = Page::recorded(&shared, &entry).unwrap();
    let pages = worker::Pages::patient();
    let drawn = pages.draw(page).expect("a picture");
    assert_eq!(
        (drawn.picture.height, drawn.picture.recorded),
        (1700, 1),
        "drawn with its recorded style sheet"
    );
    pages.stop();
}

/// Without the DevTools guard the process alone must hold: a browser
/// started as the renderer's, asked for the server's address directly.
#[test]
fn the_browser_process_has_no_way_out_even_unguarded() {
    let Some(_turn) = browser_turn() else {
        return;
    };
    let net = Network::new();
    let bin = webprobe_support::paths::chromium().unwrap();
    let off = browser_sandbox::off_for(&bin);
    let mut browser = Browser::start(&bin, off, PATIENT.start, &AtomicBool::new(false)).unwrap();
    let error = browser
        .open_unguarded(&format!("http://{}/", net.at()), PATIENT.page)
        .expect("the navigation must fail");
    assert!(error.contains("ERR_"), "{error}");
    drop(browser);
    assert_eq!(net.arrivals(), 0, "the process reached the network");
    net.assert_it_can_be_reached();
}

/// Says which it is when a picture fails: the offline emulation stopping
/// the stored response, or something else.
#[test]
fn the_offline_emulation_does_not_stop_the_stored_response() {
    let Some(_turn) = browser_turn() else {
        return;
    };
    let p = page(html(
        "",
        "<body style='margin:0'><div style='height:1234px'>x</div>",
    ));
    let draw = |offline| {
        let setup = Setup {
            offline,
            ..patient()
        };
        Renderer::new(no_stop())
            .draw_with(&p, &mut Nothing, setup)
            .map(|picture| picture.height)
    };
    let online = draw(false);
    assert_eq!(
        online,
        Ok(1234),
        "drawing fails without the offline emulation too: that is not the cause"
    );
    let offline = draw(true);
    assert_eq!(
        offline,
        Ok(1234),
        "Network.emulateNetworkConditions stops fulfilled requests: drop Setup::offline"
    );
}

/// A script's answer, as the height of its page.
fn height_after(script: &str) -> u32 {
    let body = format!(
        "<body style='margin:0'><div id='d' style='height:900px'></div>\
         <script>const say = h => {{ document.getElementById('d').style.height = h + 'px'; }};\
         {script}</script>"
    );
    let mut p = page(html("", &body));
    p.scripts = true;
    Renderer::new(no_stop())
        .draw_with(&p, &mut Nothing, trusted())
        .expect("a picture")
        .height
}

#[test]
fn a_page_that_goes_elsewhere_is_drawn_as_it_was_stored() {
    let Some(_turn) = browser_turn() else {
        return;
    };
    assert_eq!(
        height_after("say(1100); location.href = 'http://shop.test/other';"),
        1100
    );
}

#[test]
fn a_page_has_no_storage_and_no_cookies() {
    let Some(_turn) = browser_turn() else {
        return;
    };
    assert_eq!(
        height_after(
            "let refused = 0;\
             try { localStorage.setItem('a', 'b'); } catch (e) { refused++; }\
             try { document.cookie = 'a=b'; } catch (e) { refused++; }\
             say(1000 + refused);"
        ),
        1002
    );
}

#[test]
fn a_page_cannot_read_a_local_file() {
    let Some(_turn) = browser_turn() else {
        return;
    };
    let path = std::env::temp_dir().join(format!(
        "webprobe-render-test-{}-{:x}.svg",
        std::process::id(),
        util::now_millis()
    ));
    std::fs::write(
        &path,
        "<svg xmlns='http://www.w3.org/2000/svg' width='9' height='9'/>",
    )
    .unwrap();
    let height = height_after(&format!(
        "const i = new Image(); i.onload = () => say(2000); i.onerror = () => say(1300);\
         i.src = 'file://{}';",
        path.display()
    ));
    std::fs::remove_file(&path).unwrap();
    assert_eq!(height, 1300, "2000 means the file was read");
}

#[test]
fn a_tall_page_is_cut_and_says_so() {
    let Some(_turn) = browser_turn() else {
        return;
    };
    let mut p = page(html("", "<div style='height:90000px'>x</div>"));
    p.max_side = 2000;
    let mut renderer = Renderer::new(no_stop());
    let picture = renderer
        .draw_with(&p, &mut Nothing, patient())
        .expect("a picture");
    assert_eq!(
        (picture.width, picture.height, picture.cut),
        (640, 2000, true)
    );
    // The next page is drawn by the same browser.
    let pid = renderer.browser.as_ref().map(Browser::pid);
    p.response = html("", "<div style='height:1000px'>x</div>").into_bytes();
    let second = renderer.draw_with(&p, &mut Nothing, patient());
    assert!(!second.expect("a second picture").cut);
    assert_eq!(renderer.browser.as_ref().map(Browser::pid), pid);
}
