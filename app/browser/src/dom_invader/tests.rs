use std::sync::Arc;
use std::sync::mpsc::{Receiver, channel};

use serde_json::{Value, json};
use webprobe_core::net::Shared;

use super::driver::{Driver, MAX_FORGED};
use super::*;

#[test]
fn a_canary_is_plain_and_not_too_short() {
    for good in ["abcd", "wp-Canary_42", &new_canary(), &"x".repeat(64)] {
        assert!(valid_canary(good), "{good}");
    }
    for bad in [
        "",
        "abc",
        "has space",
        "quote\"s",
        "a<b>c",
        "ünïcode",
        &"x".repeat(65),
    ] {
        assert!(!valid_canary(bad), "{bad}");
    }
    assert_ne!(new_canary(), new_canary());
}

#[test]
fn the_page_frames_of_a_stack_leave_out_the_script_itself() {
    let stack = "Error\n    at stack (webprobe-dom-invader.js:60:18)\n    at HTMLDivElement.set (webprobe-dom-invader.js:130:9)\n    at show (http://a.test/app.js:3:40)\n    at http://a.test/:9:1";
    assert_eq!(
        page_frames(stack),
        ["show (http://a.test/app.js:3:40)", "http://a.test/:9:1"]
    );
    assert!(page_frames("").is_empty());
}

/// A driver without a browser: what it would send is collected.
struct Bench {
    shared: Arc<Shared>,
    driver: Driver,
    sent: Receiver<String>,
    /// The script context of the document that was loaded last.
    context: i64,
}

impl Bench {
    /// DOM Invader on, with `http://in.test/` in scope, and a tab attached
    /// as session "S".
    fn new() -> Bench {
        let shared = Shared::in_memory();
        shared.scope.lock().add_url("http://in.test/", true);
        let settings = Settings {
            on: true,
            canary: "canary77".into(),
            clobbering: false,
        };
        set(&shared, settings);
        let (send, sent) = channel();
        let driver = Driver::new(&shared, Box::new(move |m| drop(send.send(m))));
        let mut bench = Bench {
            shared,
            driver,
            sent,
            context: 0,
        };
        bench.driver.apply_settings();
        bench.attach("S", None, "page", "about:blank", true);
        bench
    }

    /// What was sent since the last call.
    fn sent(&self) -> Vec<Value> {
        (self.sent.try_iter())
            .map(|m| serde_json::from_str(&m).unwrap())
            .collect()
    }

    fn methods(&self) -> Vec<String> {
        (self.sent().iter())
            .map(|m| m["method"].as_str().unwrap().to_string())
            .collect()
    }

    fn event(&mut self, session: Option<&str>, method: &str, params: Value) {
        let mut message = json!({"method": method, "params": params});
        if let Some(session) = session {
            message["sessionId"] = session.into();
        }
        self.driver.message(message.to_string().as_bytes());
    }

    fn attach(
        &mut self,
        session: &str,
        parent: Option<&str>,
        kind: &str,
        url: &str,
        waiting: bool,
    ) {
        let target = json!({"sessionId": session, "waitingForDebugger": waiting,
            "targetInfo": {"type": kind, "url": url, "targetId": session}});
        self.event(parent, "Target.attachedToTarget", target);
    }

    /// The browser asks for the document at `url` for the tab's frame.
    fn request(&mut self, url: &str) {
        let url = url.split('#').next().unwrap();
        let request = json!({"requestId": "R1", "frameId": "F", "request": {"url": url}});
        self.event(Some("S"), "Fetch.requestPaused", request);
    }

    /// The tab's frame shows the document at `url`, in a new script context.
    fn commit(&mut self, url: &str) {
        let (address, fragment) = url.split_once('#').unwrap_or((url, ""));
        let mut frame = json!({"id": "F", "url": address});
        if !fragment.is_empty() {
            frame["urlFragment"] = format!("#{fragment}").into();
        }
        self.event(Some("S"), "Page.frameNavigated", json!({"frame": frame}));
        self.context += 1;
        let context = json!({"id": self.context, "auxData": {"frameId": "F", "isDefault": true}});
        self.event(
            Some("S"),
            "Runtime.executionContextCreated",
            json!({"context": context}),
        );
    }

    /// The tab loads `url`. What was sent before the request went on.
    fn load(&mut self, url: &str) -> Vec<Value> {
        self.sent();
        self.request(url);
        let sent = self.sent();
        assert_eq!(sent.last().unwrap()["method"], "Fetch.continueRequest");
        assert_eq!(sent.last().unwrap()["params"]["requestId"], "R1");
        self.commit(url);
        sent
    }

    /// The reporting function is called in the newest context with `payload`.
    fn report(&mut self, payload: &str) {
        let name = self.driver.names().binding.clone();
        let call = json!({"name": name, "payload": payload, "executionContextId": self.context});
        self.event(Some("S"), "Runtime.bindingCalled", call);
    }

    /// The script reports `message`, with the secret.
    fn script_reports(&mut self, message: &str) {
        let secret = self.driver.names().secret.clone();
        self.report(&format!("{secret}{message}"));
    }

    fn visit(&self) -> Visit {
        results(&self.shared).visits[0].clone()
    }
}

fn message(kind: &str, name: &str, value: &str, url: &str) -> String {
    json!({"k": kind, "n": name, "v": value, "o": 0, "l": value.len(), "u": url, "s": "", "m": 0})
        .to_string()
}

#[test]
fn a_new_tab_is_set_up_before_it_runs() {
    let shared = Shared::in_memory();
    let (send, sent) = channel();
    let mut driver = Driver::new(&shared, Box::new(move |m| drop(send.send(m))));
    driver.apply_settings();
    assert!(sent.try_iter().next().is_none(), "off: nothing is sent");

    let mut bench = Bench::new();
    let sent = bench.sent();
    let methods: Vec<&str> = sent.iter().map(|m| m["method"].as_str().unwrap()).collect();
    assert_eq!(
        methods,
        [
            "Target.setAutoAttach",
            "Page.enable",
            "Runtime.enable",
            "Runtime.addBinding",
            "Page.addScriptToEvaluateOnNewDocument",
            "Fetch.enable",
            "Target.setAutoAttach",
            "Runtime.runIfWaitingForDebugger"
        ]
    );
    assert!(sent[0]["sessionId"].is_null());
    assert!(sent[1..].iter().all(|m| m["sessionId"] == "S"));
    // Only documents are held, never what a page loads.
    assert_eq!(
        sent[5]["params"]["patterns"],
        json!([{"resourceType": "Document", "requestStage": "Request"}])
    );
    // A worker is let run and let go at once.
    bench.attach("W", Some("S"), "worker", "http://in.test/w.js", true);
    let sent = bench.sent();
    assert_eq!(sent[0]["method"], "Runtime.runIfWaitingForDebugger");
    assert_eq!(sent[0]["sessionId"], "W");
    assert_eq!(sent[1]["method"], "Target.detachFromTarget");
    assert_eq!(
        (&sent[1]["sessionId"], &sent[1]["params"]["sessionId"]),
        (&json!("S"), &json!("W"))
    );
}

/// "Open link in new tab": the browser has asked for the document before
/// the tab could be set up. It is not asked for again (a link may work only
/// once); the page is listed as one that was missed. So is a page that was
/// open when DOM Invader was switched on.
#[test]
fn a_tab_that_opens_on_an_address_is_not_sent_there_again() {
    let mut bench = Bench::new();
    bench.sent();
    bench.attach("T", None, "page", "http://in.test/reset?token=1#x", true);
    bench.attach("U", None, "page", "http://out.test/page", true);
    bench.attach("V", None, "page", "http://in.test/open-before", false);
    let methods = bench.methods();
    assert!(
        methods
            .iter()
            .all(|m| m != "Page.navigate" && m != "Page.reload"),
        "{methods:?}"
    );
    let all = results(&bench.shared);
    let listed: Vec<&str> = all.visits.iter().map(|v| v.url.as_str()).collect();
    assert_eq!(
        listed,
        [
            "http://in.test/reset?token=1#x",
            "http://in.test/open-before"
        ],
        "only those in scope"
    );
    assert!(all.visits.iter().all(|v| v.missed && v.findings.is_empty()));
    // What such a page sends by itself is counted on its own row.
    let call = json!({"name": bench.driver.names().binding.clone(), "payload": "x",
        "executionContextId": 1});
    bench.event(Some("V"), "Runtime.bindingCalled", call);
    let all = results(&bench.shared);
    assert_eq!((all.visits.len(), all.visits[1].forged), (2, 1));
}

#[test]
fn a_document_in_scope_is_told_so_before_its_request_goes_on() {
    let mut bench = Bench::new();
    let sent = bench.load("http://in.test/page?x=1#frag");
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0]["method"], "Page.addScriptToEvaluateOnNewDocument");
    let source = sent[0]["params"]["source"].as_str().unwrap();
    assert!(
        source.contains(r#"{detail: ["http://in.test/page?x=1"]}"#),
        "{source}"
    );
    assert!(source.contains(&bench.driver.names().signal));
    assert!(!source.contains(&bench.driver.names().secret));
    assert_eq!(status(&bench.shared).watching, "http://in.test/page?x=1");
    // The same address again needs no second script.
    assert_eq!(bench.load("http://in.test/page?x=1").len(), 1);

    // Out of scope: the request goes on and nothing else happens.
    let mut bench = Bench::new();
    assert_eq!(bench.load("http://out.test/page").len(), 1);
    assert_eq!(status(&bench.shared).watching, "");

    // A page that leaves the scope is no longer told, once its script has
    // a name.
    let mut bench = Bench::new();
    let sent = bench.load("http://in.test/page");
    let answer = json!({"id": sent[0]["id"], "sessionId": "S", "result": {"identifier": "7"}});
    bench.driver.message(answer.to_string().as_bytes());
    bench
        .shared
        .scope
        .lock()
        .add_url("http://in.test/page", false);
    let sent = bench.load("http://in.test/page");
    assert_eq!(
        sent[0]["method"],
        "Page.removeScriptToEvaluateOnNewDocument"
    );
    assert_eq!(sent[0]["params"]["identifier"], "7");
    assert_eq!(sent.len(), 2);
}

/// A frame that gets a process of its own: its request is held in the
/// page's session, and its document starts in a new one.
#[test]
fn a_frame_in_a_process_of_its_own_is_watched_from_its_start() {
    let mut bench = Bench::new();
    bench.load("http://in.test/page");
    let request =
        json!({"requestId": "R2", "frameId": "FRAME", "request": {"url": "http://in.test/frame"}});
    bench.event(Some("S"), "Fetch.requestPaused", request);
    bench.sent();
    bench.attach("FRAME", Some("S"), "iframe", "", true);
    let sent = bench.sent();
    let scripts: Vec<&str> = (sent.iter())
        .filter(|m| m["method"] == "Page.addScriptToEvaluateOnNewDocument")
        .map(|m| m["params"]["source"].as_str().unwrap())
        .collect();
    assert_eq!(scripts.len(), 2);
    assert!(scripts[0].contains("webprobe-dom-invader.js"));
    assert!(scripts[1].contains(r#"{detail: ["http://in.test/frame"]}"#));
    assert_eq!(
        sent.last().unwrap()["method"],
        "Runtime.runIfWaitingForDebugger"
    );
    // Its results go to the page's visit.
    let frame = json!({"id": "FRAME", "parentId": "F", "url": "http://in.test/frame"});
    bench.event(
        Some("FRAME"),
        "Page.frameNavigated",
        json!({"frame": frame}),
    );
    let context = json!({"id": 1, "auxData": {"frameId": "FRAME", "isDefault": true}});
    bench.event(
        Some("FRAME"),
        "Runtime.executionContextCreated",
        json!({"context": context}),
    );
    let secret = bench.driver.names().secret.clone();
    let found = message("sink", "eval", "canary77", "http://in.test/frame");
    let call = json!({"name": bench.driver.names().binding, "payload": format!("{secret}{found}"),
        "executionContextId": 1});
    bench.event(Some("FRAME"), "Runtime.bindingCalled", call);
    let visit = bench.visit();
    assert_eq!(visit.url, "http://in.test/page");
    assert_eq!(visit.findings[0].frame_url, "http://in.test/frame");
}

#[test]
fn a_result_counts_only_with_the_secret_a_known_name_the_canary_and_the_scope() {
    let mut bench = Bench::new();
    let page = "http://in.test/page#canary77";
    bench.load(page);
    let good = message("sink", "element.innerHTML", "<b>canary77</b>", page);
    // What a page can send by itself: the same text without the secret, or
    // with a guess at it.
    bench.report(&good);
    bench.report(&format!("{}{good}", "0".repeat(32)));
    bench.report("");
    let visit = bench.visit();
    assert_eq!(visit.url, page);
    assert_eq!((visit.forged, visit.not_taken), (3, 0));
    assert!(visit.findings.is_empty(), "nothing forged is a result");

    // From the script, but not to be believed.
    for odd in [
        message("sink", "made.up", "canary77", page),
        message("source", "element.innerHTML", "canary77", page),
        message("sink", "element.innerHTML", "no marker here", page),
        message(
            "sink",
            "element.innerHTML",
            "canary77",
            "http://other.test/page",
        ),
        "not json".to_string(),
    ] {
        bench.script_reports(&odd);
    }
    let visit = bench.visit();
    assert_eq!((visit.forged, visit.not_taken), (3, 5));
    assert!(visit.findings.is_empty());

    bench.script_reports(&good);
    bench.script_reports(&good);
    bench.script_reports(&message("source", "location.hash", "#canary77", page));
    let visit = bench.visit();
    assert_eq!((visit.forged, visit.not_taken), (3, 5));
    assert_eq!(visit.findings.len(), 2, "the same result twice is one");
    assert_eq!(visit.findings[0].kind, Kind::Sink);
    assert_eq!(visit.findings[0].name, "element.innerHTML");
    assert_eq!(visit.findings[0].value, "<b>canary77</b>");
    assert_eq!(visit.findings[1].kind, Kind::Source);

    // Another function's name is not this driver's.
    let before = revision(&bench.shared);
    let call = json!({"name": "other", "payload": good, "executionContextId": bench.context});
    bench.event(Some("S"), "Runtime.bindingCalled", call);
    assert_eq!(revision(&bench.shared), before);

    // The next page in the tab is a visit of its own.
    let next = "http://in.test/next";
    bench.load(next);
    let held = message("source", "document.cookie", "a=canary77", next);
    let read = held.replace(
        r#""s":"""#,
        r#""s":"Error\n at f (http://in.test/a.js:1:1)""#,
    );
    for report in [&held, &read, &held] {
        bench.script_reports(report);
    }
    let all = results(&bench.shared);
    assert_eq!(all.visits.len(), 2);
    assert_eq!(all.visits[1].url, next);
    assert_eq!(
        all.visits[1].findings.len(),
        1,
        "held, then read: one source"
    );
    assert!(all.visits[1].findings[0].stack.contains("a.js"));
    clear(&bench.shared);
    assert!(results(&bench.shared).visits.is_empty());
}

/// The secret alone is not enough: the browser has to say that the report
/// comes from a document whose request was held and found in scope.
#[test]
fn a_report_is_taken_only_from_a_document_that_was_checked() {
    let page = "http://in.test/page";
    let good = message("sink", "eval", "canary77", page);
    let taken = |bench: &Bench| {
        let visit = bench.visit();
        (visit.findings.len(), visit.not_taken)
    };

    // The document was shown without its request being held: it was open
    // before, or the browser had asked for it before the tab was set up.
    let mut bench = Bench::new();
    bench.commit(page);
    bench.script_reports(&good);
    assert_eq!(taken(&bench), (0, 1));

    // Another address was asked for than the one that is shown.
    let mut bench = Bench::new();
    bench.request("http://in.test/first");
    bench.commit(page);
    bench.script_reports(&good);
    assert_eq!(taken(&bench), (0, 1));

    // The context is not the document's own: it is older than the document
    // (a window that was kept), or not known at all.
    let mut bench = Bench::new();
    bench.load("http://in.test/before");
    let old = bench.context;
    bench.request(page);
    let frame = json!({"id": "F", "url": page});
    bench.event(Some("S"), "Page.frameNavigated", json!({"frame": frame}));
    bench.context = old;
    bench.script_reports(&good);
    bench.context = 99;
    bench.script_reports(&good);
    assert_eq!(taken(&bench), (0, 2));

    // A page that changed its own address is still the same document, as
    // long as it stays on its site and in scope.
    let mut bench = Bench::new();
    bench.load(page);
    bench.script_reports(&message(
        "sink",
        "eval",
        "canary77",
        "http://in.test/route/2#x",
    ));
    assert_eq!(taken(&bench), (1, 0));
    bench.script_reports(&message(
        "sink",
        "eval",
        "canary77",
        "http://other.test/page",
    ));
    bench.script_reports(&message(
        "sink",
        "eval",
        "canary77",
        "http://in.test:81/page",
    ));
    assert_eq!(taken(&bench), (1, 2));
    bench
        .shared
        .scope
        .lock()
        .add_url("http://in.test/admin", false);
    bench.script_reports(&message(
        "sink",
        "eval",
        "canary77",
        "http://in.test/admin/x",
    ));
    assert_eq!(taken(&bench), (1, 3));

    // The page left the scope after it was loaded.
    let mut bench = Bench::new();
    bench.load(page);
    bench.script_reports(&good);
    assert_eq!(taken(&bench), (1, 0));
    bench.shared.scope.lock().add_url(page, false);
    bench.script_reports(&message("sink", "Function", "canary77", page));
    assert_eq!(taken(&bench), (1, 1));
}

#[test]
fn a_web_message_is_recorded_and_can_be_sent_again_changed() {
    let mut bench = Bench::new();
    let page = "http://in.test/page";
    bench.load(page);
    let got = json!({"k": "message", "i": 1, "v": "{\"cmd\":\"go\"}", "l": 12, "t": "json",
        "g": "http://other.test", "r": "another window", "w": 1, "h": 2, "u": page});
    bench.script_reports(&got.to_string());
    let message = bench.visit().messages[0].clone();
    assert_eq!(message.data, "{\"cmd\":\"go\"}");
    assert_eq!(message.kind, DataKind::Json);
    assert_eq!(
        (message.origin.as_str(), message.source.as_str()),
        ("http://other.test", "another window")
    );
    assert!(message.trusted && message.listeners == 2 && message.read.is_none());
    // The handlers used the data and never asked who sent it.
    bench.script_reports(&json!({"k": "handled", "i": 1, "d": 1, "o": 0, "s": 0}).to_string());
    let read = bench.visit().messages[0].read.unwrap();
    assert_eq!((read.data, read.origin, read.source), (true, false, false));
    // Without the secret it is the page's own call, not a message.
    bench.report(&got.to_string());
    assert_eq!((bench.visit().messages.len(), bench.visit().forged), (1, 1));

    // Sent again, changed: in the script context that got it.
    bench.sent();
    bench.driver.resend(
        message.key,
        "{\"__proto__\":{\"x\":1}}",
        DataKind::Json,
        "https://evil.test",
    );
    let sent = bench.sent();
    assert_eq!(sent[0]["method"], "Runtime.evaluate");
    assert_eq!(sent[0]["params"]["contextId"], bench.context);
    assert_eq!(
        sent[0]["params"]["expression"],
        r#"window.dispatchEvent(new MessageEvent("message", {data: JSON.parse("{\"__proto__\":{\"x\":1}}"), origin: "https://evil.test", source: window}))"#
    );
    bench
        .driver
        .resend(message.key, "a\"b\n", DataKind::Text, "null");
    let sent = bench.sent();
    assert!(
        sent[0]["params"]["expression"]
            .as_str()
            .unwrap()
            .contains(r#"{data: "a\"b\n", origin: "null","#)
    );
    // A key that is not known does nothing.
    bench.driver.resend(999, "x", DataKind::Text, "null");
    assert!(bench.sent().is_empty());
    // The document is gone: nothing is sent, and the view is told why.
    bench.load("http://in.test/next");
    bench.sent();
    bench
        .driver
        .resend(message.key, "x", DataKind::Text, "null");
    assert!(bench.sent().is_empty());
    assert!(resend_notice(&bench.shared).contains("gone"));
    // What the caller is told before anything goes to a browser.
    resend(
        &bench.shared,
        message.key,
        "{not json",
        DataKind::Json,
        "null",
    );
    assert_eq!(resend_notice(&bench.shared), "The data is not JSON.");
    resend(&bench.shared, message.key, "x", DataKind::Text, "null");
    assert_eq!(resend_notice(&bench.shared), "Not connected to a browser.");
}

#[test]
fn pollution_a_gadget_and_a_name_that_was_not_defined_are_kinds_of_their_own() {
    let mut bench = Bench::new();
    let page = "http://in.test/page";
    bench.load(page);
    bench.script_reports(&message(
        "pollution",
        "Object.prototype",
        "canary77=canary77",
        page,
    ));
    bench.script_reports(&message("pollution", "Array.prototype", "canary77=1", page));
    bench.script_reports(&message(
        "sink",
        "element.innerHTML",
        "canary77-gadget-html-",
        page,
    ));
    // Clobbering was not asked for: such a report is not taken.
    let element = "<a id=\"appConfig\">";
    bench.script_reports(&message("clobber", "element.innerHTML", element, page));
    let visit = bench.visit();
    let kinds: Vec<Kind> = visit.findings.iter().map(|f| f.kind).collect();
    assert_eq!(kinds, [Kind::Pollution, Kind::Gadget]);
    assert_eq!(visit.not_taken, 2);
    let mut settings = settings(&bench.shared);
    settings.clobbering = true;
    set(&bench.shared, settings);
    bench.driver.apply_settings();
    let script = bench.sent();
    let source = script.last().unwrap()["params"]["source"].as_str().unwrap();
    assert!(source.contains("var CLOBBERING = true;"));
    bench.script_reports(&message("clobber", "element.innerHTML", element, page));
    bench.script_reports(&message("clobber", "window", "appConfig", page));
    let visit = bench.visit();
    assert_eq!(
        (visit.findings.len(), visit.findings[2].kind),
        (3, Kind::Clobber)
    );
}

/// A gadget run loads the page once more with its script, and the script
/// goes when that load is there.
#[test]
fn a_gadget_run_is_for_one_load_of_the_page() {
    let mut bench = Bench::new();
    let page = "http://in.test/page";
    bench.load(page);
    bench.script_reports(&message(
        "pollution",
        "Object.prototype",
        "canary77=canary77",
        page,
    ));
    let visit = bench.visit().id;
    bench.sent();
    bench.driver.look_for_gadgets(visit);
    let sent = bench.sent();
    assert_eq!(sent[0]["method"], "Page.addScriptToEvaluateOnNewDocument");
    assert!(
        sent[0]["params"]["source"]
            .as_str()
            .unwrap()
            .contains("canary77-gadget-")
    );
    assert_eq!(sent[1]["method"], "Page.reload");
    assert_eq!(sent.len(), 2);
    let answer = json!({"id": sent[0]["id"], "sessionId": "S", "result": {"identifier": "9"}});
    bench.driver.message(answer.to_string().as_bytes());
    let sent = bench.load(page);
    assert_eq!(sent.len(), 1, "nothing but the request going on");
    let sent = bench.sent();
    assert_eq!(
        sent[0]["method"],
        "Page.removeScriptToEvaluateOnNewDocument"
    );
    assert_eq!(sent[0]["params"]["identifier"], "9");
    // The page of a visit that is no longer in its tab cannot be loaded again.
    bench.driver.look_for_gadgets(visit);
    assert!(bench.sent().is_empty());
    assert!(resend_notice(&bench.shared).contains("no longer"));
}

/// An empty frame has no request to hold. It is the document's that holds
/// it: watched when that one was checked, and only while the script in it
/// is of the holder's own site.
#[test]
fn an_empty_frame_is_its_holders_document() {
    let page = "http://in.test/page";
    // An empty frame "B" in the tab's frame, with a script context of `from`.
    let frame = |bench: &mut Bench, url: &str, from: &str| {
        let inner = json!({"id": "B", "parentId": "F", "url": url});
        bench.event(Some("S"), "Page.frameNavigated", json!({"frame": inner}));
        bench.context += 1;
        let context = json!({"id": bench.context, "origin": from,
            "auxData": {"frameId": "B", "isDefault": true}});
        let created = json!({"context": context});
        bench.event(Some("S"), "Runtime.executionContextCreated", created);
    };
    let taken = |bench: &Bench| {
        let visit = bench.visit();
        (visit.findings.len(), visit.not_taken)
    };

    let mut bench = Bench::new();
    bench.load(page);
    for (at, url) in ["about:blank", "about:srcdoc"].into_iter().enumerate() {
        frame(&mut bench, url, "http://in.test");
        bench.script_reports(&message("sink", "eval", &format!("canary77 {at}"), url));
        assert_eq!(taken(&bench), (at + 1, 0));
        assert_eq!(bench.visit().findings[at].frame_url, url);
    }
    // It cannot say that it is another document.
    bench.script_reports(&message(
        "sink",
        "eval",
        "canary77 x",
        "http://in.test/other",
    ));
    assert_eq!(taken(&bench), (2, 1));
    // Another site filled the frame.
    frame(&mut bench, "about:blank", "http://other.test");
    bench.script_reports(&message("sink", "eval", "canary77 y", "about:blank"));
    assert_eq!(taken(&bench), (2, 2));
    // The holder left the scope.
    frame(&mut bench, "about:blank", "http://in.test");
    bench.shared.scope.lock().add_url(page, false);
    bench.script_reports(&message("sink", "eval", "canary77 z", "about:blank"));
    assert_eq!(taken(&bench), (2, 3));

    // The holder was not checked: neither is the frame.
    let mut bench = Bench::new();
    bench.commit(page);
    frame(&mut bench, "about:blank", "http://in.test");
    bench.script_reports(&message("sink", "eval", "canary77", "about:blank"));
    assert_eq!(taken(&bench), (0, 1));
}

/// The Back button: the browser shows a document it kept alive. It makes
/// the document's script context anew, the page reports, and only then
/// does the browser say which document the frame shows.
#[test]
fn a_document_that_comes_back_is_still_its_checked_self() {
    let first = "http://in.test/first";
    let second = "http://in.test/second";
    // The frame shows `url`, as load `loader`, in a new context.
    let show = |bench: &mut Bench, url: &str, loader: &str| {
        bench.request(url);
        let frame = json!({"id": "F", "url": url, "loaderId": loader});
        bench.event(Some("S"), "Page.frameNavigated", json!({"frame": frame}));
        bench.context += 1;
        let context = json!({"id": bench.context, "origin": "http://in.test",
            "auxData": {"frameId": "F", "isDefault": true}});
        bench.event(
            Some("S"),
            "Runtime.executionContextCreated",
            json!({"context": context}),
        );
    };
    let context_again = |bench: &mut Bench, id: i64| {
        bench.event(Some("S"), "Runtime.executionContextsCleared", json!({}));
        let context = json!({"id": id, "origin": "http://in.test",
            "auxData": {"frameId": "F", "isDefault": true}});
        bench.event(
            Some("S"),
            "Runtime.executionContextCreated",
            json!({"context": context}),
        );
        bench.context = id;
    };
    let rows = |bench: &Bench| -> Vec<(String, usize, u64)> {
        (results(&bench.shared).visits.iter())
            .map(|v| (v.url.clone(), v.findings.len(), v.not_taken))
            .collect()
    };

    let mut bench = Bench::new();
    show(&mut bench, first, "L1");
    let kept = bench.context;
    bench.script_reports(&message("sink", "eval", "canary77 a", first));
    show(&mut bench, second, "L2");
    bench.script_reports(&message("sink", "eval", "canary77 b", second));
    // Back: the context of the first document again, a report, and then
    // the browser names the first load.
    context_again(&mut bench, kept);
    bench.script_reports(&message("sink", "eval", "canary77 c", first));
    assert_eq!(rows(&bench).len(), 2, "held until the document is named");
    bench.sent();
    let frame = json!({"id": "F", "url": first, "loaderId": "L1"});
    bench.event(Some("S"), "Page.frameNavigated", json!({"frame": frame}));
    let all = rows(&bench);
    assert_eq!(
        all[2],
        (first.to_string(), 1, 0),
        "on a row of its own: {all:?}"
    );
    assert_eq!(
        (all[1].1, all[1].2),
        (1, 0),
        "not on the row of the page before"
    );
    // The reporting function is taken off the window that came back.
    let sent = bench.sent();
    assert_eq!(sent[0]["method"], "Runtime.evaluate");
    assert_eq!(sent[0]["params"]["contextId"], kept);
    assert!(
        sent[0]["params"]["expression"]
            .as_str()
            .unwrap()
            .starts_with("delete window[\"wp")
    );
    bench.script_reports(&message("sink", "eval", "canary77 d", first));
    assert_eq!(rows(&bench)[2].1, 2);

    // A context that is ahead of a document the driver never saw is not
    // believed: the load has another name.
    let mut bench = Bench::new();
    show(&mut bench, first, "L1");
    context_again(&mut bench, 7);
    bench.script_reports(&message("sink", "eval", "canary77 e", second));
    let frame = json!({"id": "F", "url": second, "loaderId": "L9"});
    bench.event(Some("S"), "Page.frameNavigated", json!({"frame": frame}));
    bench.script_reports(&message("sink", "eval", "canary77 f", second));
    let all = rows(&bench);
    assert_eq!(all.iter().map(|row| row.1).sum::<usize>(), 0, "{all:?}");

    // A document that was not checked is not checked when it comes back.
    let mut bench = Bench::new();
    let frame = json!({"id": "F", "url": first, "loaderId": "L1"});
    bench.event(
        Some("S"),
        "Page.frameNavigated",
        json!({"frame": frame.clone()}),
    );
    show(&mut bench, second, "L2");
    context_again(&mut bench, 9);
    bench.event(Some("S"), "Page.frameNavigated", json!({"frame": frame}));
    bench.script_reports(&message("sink", "eval", "canary77 g", first));
    let all = rows(&bench);
    assert_eq!(all.iter().map(|row| row.1).sum::<usize>(), 0, "{all:?}");
}

/// The results can be kept as a value and put back: the first half of
/// keeping them in the project file.
#[test]
fn results_come_back_from_their_saved_value() {
    let mut bench = Bench::new();
    assert!(saved(&bench.shared).is_null(), "nothing to keep");
    let page = "http://in.test/page";
    bench.load(page);
    bench.script_reports(&message("sink", "eval", "canary77 a", page));
    let got = json!({"k": "message", "i": 1, "v": "hi", "l": 2, "t": "text",
        "g": "http://in.test", "r": "this window", "w": 1, "h": 1, "u": page});
    bench.script_reports(&got.to_string());
    let kept = saved(&bench.shared);
    let before = results(&bench.shared);

    let other = Shared::in_memory();
    restore(&other, &kept);
    let back = results(&other);
    assert_eq!(back.visits, before.visits);
    assert_eq!(back.visits[0].findings[0].value, "canary77 a");
    assert_eq!(back.visits[0].messages[0].data, "hi");
    // A file of an older version has fewer fields; one that does not read
    // leaves no results.
    let older = json!({"visits": [{"id": 4, "url": page}]});
    restore(&other, &older);
    assert_eq!(results(&other).visits[0].url, page);
    assert!(results(&other).visits[0].findings.is_empty());
    restore(&other, &json!({"visits": "no"}));
    assert!(results(&other).visits.is_empty());
    // A page that is loaded after results were put back gets a new number.
    restore(&bench.shared, &older);
    bench.load("http://in.test/next");
    bench.script_reports(&message(
        "sink",
        "eval",
        "canary77 b",
        "http://in.test/next",
    ));
    let ids: Vec<u64> = results(&bench.shared).visits.iter().map(|v| v.id).collect();
    assert_eq!(ids, [4, 5]);
}

#[test]
fn a_page_that_floods_is_no_longer_listened_to() {
    let mut bench = Bench::new();
    bench.load("http://in.test/");
    for _ in 0..MAX_FORGED - 1 {
        bench.report("x");
    }
    assert!(bench.methods().is_empty());
    bench.report("x");
    assert_eq!(bench.methods(), ["Runtime.removeBinding"]);
    assert_eq!(bench.visit().forged, MAX_FORGED);
}

#[test]
fn switched_off_every_page_is_let_go() {
    let mut bench = Bench::new();
    bench.load("http://in.test/");
    let mut settings = settings(&bench.shared);
    // Another canary: new documents get a script with it.
    settings.canary = "other-canary".into();
    set(&bench.shared, settings.clone());
    bench.driver.apply_settings();
    let sent = bench.sent();
    assert_eq!(sent.len(), 1);
    let source = sent[0]["params"]["source"].as_str().unwrap();
    assert!(source.contains(r#"var CANARY = "other-canary";"#));
    settings.on = false;
    set(&bench.shared, settings.clone());
    bench.driver.apply_settings();
    let sent = bench.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["method"], "Target.setAutoAttach");
    assert_eq!(sent[0]["params"]["autoAttach"], false);
    assert!(sent[0]["sessionId"].is_null());
    // What still arrives from a page is not taken.
    bench.report("x");
    assert!(results(&bench.shared).visits.is_empty());
    // A canary that is not valid is the same as off.
    settings.on = true;
    settings.canary = "a b".into();
    set(&bench.shared, settings);
    bench.driver.apply_settings();
    assert!(bench.methods().is_empty());
}
