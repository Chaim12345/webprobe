use super::*;
use webprobe_core::ext_host::{EditorTab, ExtUi, LoadedExtension};

/// What a fake extension got, and the edit it has to tell.
#[derive(Default)]
struct Seen {
    /// Each message: the request, and the tab it was to show.
    got: Mutex<Vec<(String, Option<String>)>>,
    edit: Mutex<Option<Vec<u8>>>,
}

struct Fake(&'static str, Arc<Seen>);

impl ProxyHooks for Fake {
    fn extension_name(&self) -> &str {
        self.0
    }
    fn ui(&self) -> Option<ExtUi> {
        Some(ExtUi {
            visible: true,
            request_editors: 1,
            response_editors: 1,
            ..Default::default()
        })
    }
    fn open_in_editors(
        &self,
        msg: &MenuMessage,
        _tool: &str,
        show: Option<&str>,
    ) -> Vec<EditorTab> {
        let request = String::from_utf8_lossy(&msg.request).into_owned();
        let tab = |caption: &str, enabled, request| EditorTab {
            caption: caption.into(),
            title: format!("Editor: {caption}"),
            enabled,
            request,
        };
        let tabs = vec![
            tab("Token", request.contains("token"), true),
            tab("Answer", msg.response.is_some(), false),
        ];
        (self.1.got.lock()).push((request, show.map(str::to_string)));
        tabs
    }
    fn edited_request(&self, _now: bool) -> Option<Vec<u8>> {
        self.1.edit.lock().take()
    }
}

fn session(names: &[&'static str]) -> (Arc<Shared>, Vec<Arc<Seen>>) {
    let shared = Shared::in_memory();
    let seen: Vec<Arc<Seen>> = names.iter().map(|_| Arc::default()).collect();
    webprobe_core::ext_host::with_host(&shared, |host| {
        for (name, seen) in names.iter().zip(&seen) {
            let fake = Fake(name, Arc::clone(seen));
            host.extensions.push(LoadedExtension::new(fake));
        }
    });
    (shared, seen)
}

/// One frame of a pane that shows `text` as the request `target`.
fn frame(follow: &mut Follow, shared: &Arc<Shared>, target: &str, text: &str) -> Option<Vec<u8>> {
    let shown = Shown {
        tool: "Repeater",
        target: target.into(),
        version: (0, 0),
        text: Some(text),
    };
    follow.show(shared, &egui::Context::default(), shown, || {
        let request = request_of(text);
        move |_: &Shared| {
            Some(MenuMessage {
                request,
                ..Default::default()
            })
        }
    })
}

fn until<T>(mut what: impl FnMut() -> Option<T>) -> T {
    let started = Instant::now();
    loop {
        if let Some(found) = what() {
            return found;
        }
        assert!(started.elapsed() < Duration::from_secs(20), "never came");
        std::thread::yield_now();
    }
}

fn requests(seen: &Seen) -> Vec<String> {
    seen.got.lock().iter().map(|(r, _)| r.clone()).collect()
}

const FIRST: &str = "GET /token HTTP/1.1\r\n\r\n";
const EDITED: &str = "GET /token?edited HTTP/1.1\r\n\r\n";

#[test]
fn a_message_is_handed_over_once_and_lists_its_editors() {
    let (shared, seen) = session(&["One"]);
    let mut follow = Follow::default();
    until(|| {
        assert_eq!(frame(&mut follow, &shared, "Repeater:1", FIRST), None);
        (!follow.editors(false).is_empty()).then_some(())
    });
    let listed: Vec<String> = (follow.editors(false).iter())
        .map(|e| e.caption.clone())
        .collect();
    assert_eq!(listed, ["Token"]);
    assert!(follow.editors(true).is_empty(), "there is no response");
    assert_eq!(requests(&seen[0]), [FIRST]);

    // Line ends alone are no change, and neither is another frame.
    frame(
        &mut follow,
        &shared,
        "Repeater:1",
        &FIRST.replace("\r\n", "\n"),
    );
    assert_eq!(follow.seq, 1);
    // One it does not handle: the list of the last one is gone at once.
    frame(&mut follow, &shared, "Repeater:2", "GET / HTTP/1.1\r\n\r\n");
    assert!(follow.editors(false).is_empty());
    until(|| (requests(&seen[0]).len() == 2).then_some(()));
    assert!(seen[0].got.lock().iter().all(|(_, show)| show.is_none()));

    let editor = Editor {
        extension: "One".into(),
        caption: "Token".into(),
        title: "Editor: Token".into(),
    };
    follow.raise(&shared, &egui::Context::default(), editor);
    until(|| {
        let got = seen[0].got.lock();
        (got.last()?.1.as_deref() == Some("Editor: Token")).then_some(())
    });
}

#[test]
fn an_edit_comes_back_and_reaches_the_other_extensions() {
    let (shared, seen) = session(&["One", "Two"]);
    let mut follow = Follow::default();
    frame(&mut follow, &shared, "Repeater:1", FIRST);
    until(|| (requests(&seen[1]).len() == 1).then_some(()));
    *seen[0].edit.lock() = Some(EDITED.into());
    let request = until(|| frame(&mut follow, &shared, "Repeater:1", FIRST));
    assert_eq!(request, EDITED.as_bytes());
    until(|| (requests(&seen[1]) == [FIRST, EDITED]).then_some(()));
    // The pane has it now, and the editor it came from is left alone.
    assert_eq!(frame(&mut follow, &shared, "Repeater:1", EDITED), None);
    assert_eq!(follow.seq, 1);
    assert_eq!(requests(&seen[0]), [FIRST]);
}

#[test]
fn an_edit_does_not_overwrite_a_newer_one_made_here() {
    let (shared, seen) = session(&["One"]);
    let mut follow = Follow::default();
    frame(&mut follow, &shared, "Repeater:1", FIRST);
    until(|| (requests(&seen[0]).len() == 1).then_some(()));
    let newer = "GET /token/mine HTTP/1.1\r\n\r\n";
    *seen[0].edit.lock() = Some(EDITED.into());
    until(|| (!follow.found.lock().edits.is_empty()).then_some(()));
    assert_eq!(frame(&mut follow, &shared, "Repeater:1", newer), None);
    assert!(follow.found.lock().edits.is_empty(), "it is dropped");
    // The editors get the newer text instead.
    until(|| (requests(&seen[0]).last()? == newer).then_some(()));
}

/// An edit made just before another message was selected waits for its own.
#[test]
fn an_edit_waits_for_the_message_it_is_of() {
    let (shared, seen) = session(&["One"]);
    let mut follow = Follow::default();
    frame(&mut follow, &shared, "Repeater:1", FIRST);
    until(|| (requests(&seen[0]).len() == 1).then_some(()));
    *seen[0].edit.lock() = Some(EDITED.into());
    let other = "GET /token/2 HTTP/1.1\r\n\r\n";
    frame(&mut follow, &shared, "Repeater:2", other);
    until(|| (requests(&seen[0]).last()? == other).then_some(()));
    assert_eq!(frame(&mut follow, &shared, "Repeater:2", other), None);
    let request = frame(&mut follow, &shared, "Repeater:1", FIRST);
    assert_eq!(request.as_deref(), Some(EDITED.as_bytes()));
}

#[test]
fn text_being_typed_goes_out_when_it_rests() {
    let (shared, seen) = session(&["One"]);
    let mut follow = Follow::default();
    frame(&mut follow, &shared, "Repeater:1", FIRST);
    until(|| (requests(&seen[0]).len() == 1).then_some(()));
    let typed = "GET /token/typed HTTP/1.1\r\n\r\n";
    let started = Instant::now();
    until(|| {
        frame(&mut follow, &shared, "Repeater:1", typed);
        (follow.seq == 2).then_some(())
    });
    assert!(started.elapsed() >= REST);
    until(|| (requests(&seen[0]) == [FIRST, typed]).then_some(()));
}

#[test]
fn without_editors_nothing_runs() {
    let shared = Shared::in_memory();
    let mut follow = Follow::default();
    assert_eq!(frame(&mut follow, &shared, "Repeater:1", FIRST), None);
    assert!(follow.jobs.is_none() && follow.sent.is_none());
    assert!(!fits(MAX_MESSAGE, 1) && fits(MAX_MESSAGE, 0));
}
