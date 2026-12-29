//! DOM Invader against a real browser and a site on the loopback address.
//! Skipped where no Chromium is installed.

use std::io::{Read, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::json;
use webprobe_core::driven_browser::{self, DrivenBrowser, Kind as BrowserKind};
use webprobe_core::net::Shared;
use webprobe_core::sync::Mutex;

use super::*;

/// What every page of the test site does with its address, and what it
/// tells the site about itself at `/seen`.
const PAGE: &str = r#"<!doctype html><html><body><div id=a></div><script>
if (location.pathname === '/go') { location = decodeURIComponent(location.search.slice(4)); }
function show() { document.getElementById('a').innerHTML = decodeURIComponent(location.hash.slice(1)); }
show();
var x = new URLSearchParams(location.search).get('x');
if (x) { eval('window.q = "' + x + '"'); }
var cookie = document.cookie;
// Is the page watched, and can it see how results leave?
var watched = String(Object.getOwnPropertyDescriptor(Element.prototype, 'innerHTML').set).indexOf('[native code]') < 0;
var doors = Object.getOwnPropertyNames(window).filter(function (n) { return /^wp[0-9a-f]{32}$/.test(n); });
new Image().src = '/seen?page=' + encodeURIComponent(location.pathname) + '&watched=' + watched + '&doors=' + doors.length;
// A page out of scope that goes to one in scope, and meanwhile tries to pass
// off a result of its own.
if (location.pathname === '/out/forger') { setTimeout(function () { location = '/in/slow#canary77'; }, 300); }
if (location.pathname === '/in/router') { history.pushState(null, '', '/in/route/2' + location.hash); document.getElementById('a').innerHTML = 'route ' + location.hash; }
if (location.pathname === '/in/parent') { var f = document.createElement('iframe'); f.src = 'http://localhost:' + location.port + '/in/frame#canary77'; document.body.appendChild(f); }
// A handler that trusts every sender, and a message of the page to itself.
window.addEventListener('message', function (e) { document.getElementById('a').innerHTML = 'got ' + e.data; });
if (location.pathname === '/in/messages') { window.postMessage('hello canary77', '*'); }
// A page that writes into an empty frame, and one with a frame whose
// document is given in an attribute.
if (location.pathname === '/in/holder') {
  var blank = document.createElement('iframe');
  document.body.appendChild(blank);
  blank.contentDocument.body.innerHTML = 'blank ' + decodeURIComponent(location.hash.slice(1));
  var given = document.createElement('iframe');
  given.srcdoc = '<body><script>document.body.innerHTML = "given " + decodeURIComponent(parent.location.hash.slice(1));<\/script></body>';
  document.body.appendChild(given);
}
// A page that pollutes the prototype long after it has loaded, when a
// message comes.
if (location.pathname === '/in/late') {
  window.addEventListener('message', function (e) { if (e.data === 'now') { ({})['__proto__']['late_canary77'] = 'x'; } });
  setTimeout(function () { window.postMessage('now', '*'); }, 2200);
}
// A page that copies its query into an object key by key, then reads an
// option no object of its own has; and one that takes a name it did not
// define for its own, which an element of the document has as its id.
// A page that is left and comes back with the Back button. The browser
// keeps it alive meanwhile; "persisted" says so.
if (location.pathname === '/in/back1') {
  window.addEventListener('pageshow', function (e) {
    if (sessionStorage.getItem('left')) { document.getElementById('a').innerHTML = 'back ' + e.persisted + ' canary77'; }
    else { sessionStorage.setItem('left', '1'); setTimeout(function () { location = '/in/back2'; }, 300); }
  });
}
if (location.pathname === '/in/back2') { setTimeout(function () { history.back(); }, 300); }
// Back and then forward: the second page is left, kept alive, and shown
// again with the Forward button.
if (location.pathname === '/in/fwd1') {
  window.addEventListener('pageshow', function () {
    if (sessionStorage.getItem('fwd')) { setTimeout(function () { history.forward(); }, 300); }
    else { sessionStorage.setItem('fwd', '1'); setTimeout(function () { location = '/in/fwd2'; }, 300); }
  });
}
if (location.pathname === '/in/fwd2') {
  window.addEventListener('pageshow', function (e) {
    if (sessionStorage.getItem('fwd') === '2') { document.getElementById('a').innerHTML = 'forward ' + e.persisted + ' canary77'; }
    else { sessionStorage.setItem('fwd', '2'); setTimeout(function () { history.back(); }, 300); }
  });
}
if (location.pathname === '/in/merge') {
  new URLSearchParams(location.search).forEach(function (v, k) { var m = /^(\w+)\[(\w+)\]$/.exec(k); if (m) { ({})[m[1]][m[2]] = v; } });
  var options = {};
  if (options.html) { document.getElementById('a').innerHTML = options.html; }
}
if (location.pathname === '/in/clobber') {
  document.body.insertAdjacentHTML('beforeend', '<a id=appConfig href=/x>');
  document.getElementById('a').innerHTML = window.appConfig || 'none';
}
if (location.pathname === '/in/leaves') { setTimeout(function () { location = '/out/page?x=canary77#canary77'; }, 300); }
setInterval(function () {
  Object.getOwnPropertyNames(window).forEach(function (n) {
    if (/^wp[0-9a-f]{32}$/.test(n)) {
      try { window[n](JSON.stringify({k: 'sink', n: 'eval', v: 'canary77 forged', o: 0, l: 15, u: location.href, s: '', m: 0})); } catch (e) {}
    }
  });
}, 50);
</script></body></html>"#;

/// A site on a loopback port: every path answers [`PAGE`]. The port, and
/// the request lines it got.
fn site() -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let got = Arc::new(Mutex::new(Vec::new()));
    let log = got.clone();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let log = log.clone();
            std::thread::spawn(move || {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut buf) {
                        Ok(n) if n > 0 => raw.extend_from_slice(&buf[..n]),
                        _ => return,
                    }
                }
                let head = String::from_utf8_lossy(&raw).into_owned();
                let line = head.lines().next().unwrap_or("").to_string();
                if line.starts_with("GET /in/slow") {
                    std::thread::sleep(Duration::from_millis(700));
                }
                log.lock().push(line.clone());
                if line.starts_with("GET /in/redirect") {
                    let moved = "HTTP/1.1 302 Found\r\nLocation: /in/landed#canary77\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(moved.as_bytes());
                    return;
                }
                let answer = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: seen=canary77; Path=/in\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{PAGE}",
                    PAGE.len()
                );
                let _ = stream.write_all(answer.as_bytes());
            });
        }
    });
    (port, got)
}

fn wait_for(what: &str, done: impl Fn() -> bool) {
    let t0 = Instant::now();
    while !done() {
        assert!(t0.elapsed() < Duration::from_secs(30), "{what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Whether `visit` is of the page at `path`. The page a tab starts from has
/// that path in its query, and on a busy machine a row of its own (#2186).
fn shows(visit: &Visit, path: &str) -> bool {
    let after_host = visit.url.splitn(4, '/').nth(3).unwrap_or("");
    after_host.starts_with(&path[1..])
}

/// Open `url` in a new tab the way a person does: the tab is there first
/// and then goes to the address (here from a page out of scope).
fn open_tab(shared: &Shared, url: &str) {
    let (site, path) = url.split_at(url.find("/in/").unwrap());
    open_direct(
        shared,
        &format!("{site}/go?to={}", path.replace('#', "%23")),
    );
}

/// Open a new tab directly on `url`, as "Open link in new tab" does.
fn open_direct(shared: &Shared, url: &str) {
    let command =
        json!({"id": 900_000_000u64, "method": "Target.createTarget", "params": {"url": url}});
    let links = slot(shared).links.lock().clone();
    assert!(
        links
            .iter()
            .any(|link| link.send(Input::Raw(command.to_string())).is_ok())
    );
}

#[test]
fn the_canary_is_followed_in_scope_and_nowhere_else_against_live_browser() {
    let Some(binary) = webprobe_core::crawl::chromium_binary() else {
        return;
    };
    let (port, got) = site();
    let shared = Shared::in_memory();
    let origin = format!("http://127.0.0.1:{port}");
    shared.scope.lock().add_url(&format!("{origin}/in/"), true);
    let other_site = format!("http://localhost:{port}/in/");
    shared.scope.lock().add_url(&other_site, true);
    let folder = driven_browser::profile(BrowserKind::DomProbe, port);
    let mut cmd = std::process::Command::new(&binary);
    cmd.args(webprobe_core::browser_sandbox::args_for(
        std::path::Path::new(&binary),
    ))
    .args([
        "--headless=new",
        "--disable-gpu",
        "--no-first-run",
        PIPE_FLAG,
    ])
    .arg(format!("--user-data-dir={}", folder.display()))
    .arg("about:blank");
    let pipe = webprobe_core::util::debug_pipe(&mut cmd).unwrap();
    let _browser = DrivenBrowser::start(cmd, folder).unwrap();

    // Off: the connection is there, and no page is touched.
    drive(&shared, pipe);
    wait_for("the connection", || status(&shared).connected == 1);
    open_direct(&shared, &format!("{origin}/in/before#canary77"));
    let seen = |page: &str, watched: bool| {
        // A watched page never finds the reporting function.
        let doors = if watched { "0 " } else { "" };
        let line = format!(
            "GET /seen?page={}&watched={watched}&doors={doors}",
            page.replace('/', "%2F")
        );
        got.lock().iter().any(|l| l.starts_with(&line))
    };
    wait_for("the page loaded while off", || seen("/in/before", false));
    assert!(results(&shared).visits.is_empty());

    let on = Settings {
        on: true,
        canary: "canary77".into(),
        clobbering: false,
    };
    set(&shared, on);

    // The page that was open before is listed as not watched.
    wait_for("the row of the page that was open", || {
        (results(&shared).visits.iter()).any(|v| shows(v, "/in/before") && v.missed)
    });

    // The page that was open before can find the reporting function. What it
    // sends with it is counted and is not a result.
    wait_for("the forged calls", || {
        (results(&shared).visits.iter()).any(|v| shows(v, "/in/before") && v.forged > 0)
    });

    // So can a tab the browser opens on an address out of scope, when its
    // page starts before it is set up. The page in scope it goes to is
    // watched and finds nothing.
    open_direct(&shared, &format!("{origin}/out/forger"));
    wait_for("the page it went to", || seen("/in/slow", true));
    assert!(
        (results(&shared).visits.iter())
            .flat_map(|v| &v.findings)
            .all(|f| !f.value.contains("forged") && f.frame_url.contains("/in/slow"))
    );
    clear(&shared);

    // A page in scope: the sinks and sources the canary reached.
    open_tab(
        &shared,
        &format!("{origin}/in/page?x=canary77#<i>canary77</i>"),
    );
    wait_for("the page in scope", || seen("/in/page", true));
    let found = |visit: &Visit, kind: Kind, name: &str| {
        (visit.findings.iter()).any(|f| f.kind == kind && f.name == name)
    };
    let visit = || {
        (results(&shared).visits.into_iter())
            .find(|v| shows(v, "/in/page"))
            .unwrap_or_default()
    };
    wait_for("the results", || {
        let v = visit();
        found(&v, Kind::Sink, "element.innerHTML")
            && found(&v, Kind::Sink, "eval")
            && found(&v, Kind::Source, "location.hash")
            && found(&v, Kind::Source, "location.search")
    });
    let v = visit();
    assert_eq!(
        v.forged, 0,
        "the page in scope found no way to report: {v:?}"
    );
    let html = (v.findings.iter())
        .find(|f| f.name == "element.innerHTML")
        .unwrap();
    assert_eq!(html.value, "<i>canary77</i>");
    let frames = page_frames(&html.stack);
    assert!(frames[0].starts_with("show ("), "{frames:?}");
    assert!(frames[0].contains("/in/page"), "{frames:?}");
    let code = v.findings.iter().find(|f| f.name == "eval").unwrap();
    assert_eq!(code.value, "window.q = \"canary77\"");
    assert!(v.findings.iter().all(|f| f.value != "canary77 forged"));
    // The cookie of the first answer came back to the page, which read it.
    open_tab(&shared, &format!("{origin}/in/again"));
    wait_for("the cookie the page read", || {
        (results(&shared).visits.iter())
            .filter(|v| shows(v, "/in/again"))
            .flat_map(|v| &v.findings)
            .any(|f| f.name == "document.cookie" && !f.stack.is_empty())
    });

    // "Open link in new tab": the browser asks for the page before the tab
    // can be set up. It is asked for once only, is not watched, and is
    // listed as missed.
    open_direct(&shared, &format!("{origin}/in/once#canary77"));
    wait_for("the page that was opened directly", || {
        seen("/in/once", false)
    });
    wait_for("its row", || {
        (results(&shared).visits.iter()).any(|v| shows(v, "/in/once") && v.missed)
    });
    std::thread::sleep(Duration::from_millis(500));
    let asked = (got.lock().iter())
        .filter(|l| l.starts_with("GET /in/once"))
        .count();
    assert_eq!(asked, 1, "a link may work only once");
    assert!(
        (results(&shared).visits.iter())
            .filter(|v| shows(v, "/in/once"))
            .all(|v| v.findings.is_empty())
    );

    // A page that is reached through a redirect, and one that changes its
    // own address before it writes the canary.
    open_tab(&shared, &format!("{origin}/in/redirect"));
    wait_for("the page behind the redirect", || seen("/in/landed", true));
    open_tab(&shared, &format!("{origin}/in/router#canary77"));
    wait_for("the page that changed its address", || {
        (results(&shared).visits.iter())
            .flat_map(|v| &v.findings)
            .any(|f| f.name == "element.innerHTML" && f.frame_url.contains("/in/route/2"))
    });

    // A frame of another site, which the browser gives a process of its
    // own: its results are on the page's row.
    open_tab(&shared, &format!("{origin}/in/parent"));
    wait_for("the frame of another site", || {
        (results(&shared).visits.iter())
            .filter(|v| shows(v, "/in/parent"))
            .flat_map(|v| &v.findings)
            .any(|f| f.name == "element.innerHTML" && f.frame_url.starts_with(&other_site))
    });

    // A web message: what it carried, what the handler read of it, and
    // where its data went. Then the same message again, changed, as if from
    // another site.
    open_tab(&shared, &format!("{origin}/in/messages"));
    let messages = || {
        (results(&shared).visits.into_iter())
            .find(|v| shows(v, "/in/messages"))
            .unwrap_or_default()
    };
    wait_for("the message", || {
        let v = messages();
        v.messages.first().is_some_and(|m| m.read.is_some())
            && (v.findings.iter()).any(|f| f.value == "got hello canary77")
    });
    let v = messages();
    let first = v.messages[0].clone();
    assert_eq!(
        (first.data.as_str(), first.kind),
        ("hello canary77", DataKind::Text)
    );
    assert_eq!(
        (first.origin.as_str(), first.source.as_str()),
        (origin.as_str(), "this window")
    );
    assert!(first.trusted && first.listeners == 1);
    let read = first.read.unwrap();
    assert!(read.data && !read.origin && !read.source, "{read:?}");
    assert!(found(&v, Kind::Sink, "postMessage"));
    resend(
        &shared,
        first.key,
        "<u>again canary77</u>",
        DataKind::Text,
        "https://evil.test",
    );
    assert_eq!(resend_notice(&shared), "");
    wait_for("the message sent again", || {
        let v = messages();
        v.messages.len() == 2 && (v.findings.iter()).any(|f| f.value == "got <u>again canary77</u>")
    });
    let second = messages().messages[1].clone();
    assert_eq!(
        (second.origin.as_str(), second.trusted),
        ("https://evil.test", false)
    );

    // Empty frames: what the page writes into them is the page's.
    open_tab(&shared, &format!("{origin}/in/holder#canary77"));
    wait_for("the empty frames", || {
        let in_frames: Vec<(String, String)> = (results(&shared).visits.iter())
            .filter(|v| shows(v, "/in/holder"))
            .flat_map(|v| &v.findings)
            .filter(|f| f.name == "element.innerHTML")
            .map(|f| (f.frame_url.clone(), f.value.clone()))
            .collect();
        let has =
            |frame: &str, value: &str| in_frames.iter().any(|(f, v)| f == frame && v == value);
        has("about:blank", "blank canary77") && has("about:srcdoc", "given canary77")
    });

    // Pollution that comes long after the page has loaded, when a message
    // arrives, is seen too.
    open_tab(&shared, &format!("{origin}/in/late"));
    wait_for("the late pollution", || {
        (results(&shared).visits.iter())
            .filter(|v| shows(v, "/in/late"))
            .flat_map(|v| &v.findings)
            .any(|f| f.kind == Kind::Pollution && f.value == "late_canary77=x")
    });

    // The Back button: the page that comes back is still watched, and what
    // it does then is on a row of its own.
    open_tab(&shared, &format!("{origin}/in/back1"));
    let came_back = |v: &Visit| v.findings.iter().any(|f| f.value == "back true canary77");
    wait_for("the page that came back", || {
        (results(&shared).visits.iter()).any(|v| shows(v, "/in/back1") && came_back(v))
    });
    assert!(
        (results(&shared).visits.iter()).all(|v| !shows(v, "/in/back2") || !came_back(v)),
        "not on the row of the page it came back from"
    );

    // The Forward button does the same for the page that was left by Back.
    open_tab(&shared, &format!("{origin}/in/fwd1"));
    let went_forward = |v: &Visit| {
        v.findings
            .iter()
            .any(|f| f.value == "forward true canary77")
    };
    wait_for("the page that came back with Forward", || {
        (results(&shared).visits.iter()).any(|v| shows(v, "/in/fwd2") && went_forward(v))
    });
    assert!(
        (results(&shared).visits.iter()).all(|v| !shows(v, "/in/fwd1") || !went_forward(v)),
        "not on the row of the page it came from"
    );

    // Prototype pollution: the address writes a property to the object all
    // others inherit from. Then, on request, the page is loaded again with
    // marked properties there, and a sink that takes one is a gadget.
    open_tab(
        &shared,
        &format!("{origin}/in/merge?__proto__[canary77]=canary77"),
    );
    let merges = || {
        (results(&shared).visits.into_iter())
            .filter(|v| shows(v, "/in/merge"))
            .collect::<Vec<Visit>>()
    };
    wait_for("the polluted prototype", || {
        (merges().iter()).any(|v| found(v, Kind::Pollution, "Object.prototype"))
    });
    let first = merges()[0].clone();
    assert!(!found(&first, Kind::Gadget, "element.innerHTML"));
    look_for_gadgets(&shared, first.id);
    let t0 = Instant::now();
    while !(merges().iter()).any(|v| found(v, Kind::Gadget, "element.innerHTML")) {
        assert!(
            t0.elapsed() < Duration::from_secs(30),
            "no gadget: {:?}, {:#?}",
            resend_notice(&shared),
            merges()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let gadget = (merges().into_iter())
        .flat_map(|v| v.findings)
        .find(|f| f.kind == Kind::Gadget)
        .unwrap();
    assert_eq!(gadget.value, "canary77-gadget-html-");
    // The properties of the run itself are not listed as pollution.
    assert!(
        (merges().iter())
            .flat_map(|v| &v.findings)
            .all(|f| f.kind != Kind::Pollution || !f.value.contains("-gadget-"))
    );

    // DOM clobbering, when it is asked for: a sink that is given an element
    // where it expects text. Not before.
    open_tab(&shared, &format!("{origin}/in/clobber"));
    wait_for("the page without clobbering", || seen("/in/clobber", true));
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        (results(&shared).visits.iter())
            .flat_map(|v| &v.findings)
            .all(|f| f.kind != Kind::Clobber)
    );
    let mut with = settings(&shared);
    with.clobbering = true;
    set(&shared, with);
    std::thread::sleep(Duration::from_millis(300));
    open_tab(&shared, &format!("{origin}/in/clobber"));
    let clobbered = || {
        (results(&shared).visits.into_iter())
            .flat_map(|v| v.findings)
            .find(|f| f.kind == Kind::Clobber)
    };
    wait_for("the element that reached a sink", || clobbered().is_some());
    let element = clobbered().unwrap();
    assert_eq!(
        (element.name.as_str(), element.value.as_str()),
        ("element.innerHTML", "<a id=\"appConfig\">")
    );

    // A page out of scope does the same and is not watched: nothing of it
    // is replaced, and it finds no way to report.
    open_tab(&shared, &format!("{origin}/in/leaves"));
    wait_for("the page out of scope", || seen("/out/page", false));
    assert!(
        results(&shared)
            .visits
            .iter()
            .all(|v| !v.url.contains("/out/"))
    );

    // Off again: a new page in scope is left alone. The pages still open may
    // have sent something just before.
    set(&shared, Settings::default());
    wait_for("the last calls", || {
        clear(&shared);
        std::thread::sleep(Duration::from_millis(300));
        results(&shared).visits.is_empty()
    });
    open_tab(&shared, &format!("{origin}/in/after#canary77"));
    wait_for("the page loaded after", || seen("/in/after", false));
    assert!(results(&shared).visits.is_empty());
}
