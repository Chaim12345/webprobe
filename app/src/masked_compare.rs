//! Comparer's "Masked" (#2094, Burp's "Compare masked responses"): the
//! requests of two items are sent several times each, and what is another
//! one in every answer to the same request is greyed out. Nothing is sent
//! before the user has seen how much and pressed the button.

use crate::background_job::Job;
use crate::dialog::WindowExt as _;
use crate::repeater_ops::{FollowMode, Service, send_following_with};
use crate::sent::Sent;
use crate::{App, feedback, net, theme};
use eframe::egui::{self, RichText};
use std::borrow::Cow;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use webprobe_core::compare::{self, Comparison};
use webprobe_core::conversion_tags as tags;

/// How often each of the two requests can be sent.
const TIMES: std::ops::RangeInclusive<usize> = 2..=10;

/// Methods that are not meant to change anything.
const SAFE: [&str; 3] = ["GET", "HEAD", "OPTIONS"];

impl Sent {
    fn method(&self) -> String {
        let first = self.request.split(|b| *b == b' ').next();
        String::from_utf8_lossy(first.unwrap_or_default()).into_owned()
    }

    fn is_safe(&self) -> bool {
        SAFE.contains(&self.method().as_str())
    }

    fn service(&self) -> Service {
        Service::new(&self.host, self.port, self.https)
    }

    /// "GET https://a.test/x"
    fn line(&self) -> String {
        let text = String::from_utf8_lossy(&self.request);
        let url = crate::repeater_ops::request_url(&text, &self.service());
        let line = format!("{} {url}", self.method());
        match line.char_indices().nth(120) {
            Some((cut, _)) => format!("{}\u{2026}", &line[..cut]),
            None => line,
        }
    }
}

/// What a run came to.
pub struct Answers {
    pub items: (usize, usize),
    pub result: Comparison,
    /// The first answer to each.
    pub first: (Vec<u8>, Vec<u8>),
}

struct Run {
    done: Arc<AtomicUsize>,
    total: usize,
    stop: Arc<AtomicBool>,
    job: Job<Result<Answers, String>>,
}

impl Drop for Run {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

/// The window's state.
#[derive(Default)]
pub struct Masked {
    asked: Option<Pair>,
    run: Option<Run>,
}

struct Pair {
    items: (usize, usize),
    sent: [Sent; 2],
    times: usize,
    /// The user wants requests sent again that may change something.
    anyway: bool,
}

impl Masked {
    /// Ask about the requests of these two items.
    pub fn ask(&mut self, items: (usize, usize), first: Sent, second: Sent) {
        self.run = None;
        self.asked = Some(Pair {
            items,
            sent: [first, second],
            times: 3,
            anyway: false,
        });
    }

    /// Close it; a run stops. For when the items are others now.
    pub fn close(&mut self) {
        *self = Masked::default();
    }
}

/// Send each request `times` times, in turns, one after the other. Stops at
/// the first that gets no answer.
fn send_all(
    sent: &[Sent; 2],
    times: usize,
    stop: &AtomicBool,
    done: &AtomicUsize,
    send: &dyn Fn(&Sent) -> Result<Vec<u8>, String>,
) -> Result<[Vec<Vec<u8>>; 2], String> {
    let mut answers = [Vec::new(), Vec::new()];
    for _ in 0..times {
        for (sent, answers) in sent.iter().zip(&mut answers) {
            if stop.load(Ordering::SeqCst) {
                return Err("Stopped".into());
            }
            answers.push(send(sent)?);
            done.fetch_add(1, Ordering::SeqCst);
        }
    }
    Ok(answers)
}

/// The request as Repeater has to get it. The user wrote no conversion tag in
/// one that is not from a tab.
fn to_send<'a>(shared: &net::Shared, sent: &'a Sent) -> Cow<'a, [u8]> {
    match sent.tab {
        None if tags::switched_on(shared, tags::TagTool::Repeater) => tags::escape(&sent.request),
        _ => Cow::Borrowed(&sent.request),
    }
}

fn start(app: &mut App, ctx: &egui::Context) {
    let Some(pair) = &app.comparer.masked.asked else {
        return;
    };
    let (sent, times, items) = (pair.sent.clone(), pair.times, pair.items);
    let done = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let mut run = Run {
        done: done.clone(),
        total: 2 * times,
        stop: stop.clone(),
        job: Job::default(),
    };
    let shared = app.shared.clone();
    // The settings of the tab a request came from, or Repeater's.
    let (own, common) = (
        app.rops.tab_options.clone(),
        crate::repeater_tab_options::common(app),
    );
    run.job.start(ctx, "masked-compare", move || {
        // As Repeater sends them: its session rules and tags apply. No
        // redirection is followed, so the count is what is sent.
        let _tool = net::tool_scope("Repeater");
        let send = |sent: &Sent| {
            let text = String::from_utf8_lossy(&sent.request);
            let options = (sent.tab).and_then(|t| own.get(&t)).unwrap_or(&common);
            let choice = crate::repeater_ops::http2_choice(
                &text,
                options.allow_http2_alpn_override,
                options.strip_connection_header_over_http2,
            );
            let request = to_send(&shared, sent);
            let got = send_following_with(
                &shared,
                &request,
                &sent.service(),
                Some(choice),
                None,
                sent.tab,
                FollowMode::Never,
                false,
                false,
                false,
                &|| stop.load(Ordering::SeqCst),
                &|_, _| {},
            );
            let why = got.error.unwrap_or_else(|| "no answer".into());
            // Packed bodies have nothing to mask or to compare.
            let unpack = options.unpack_gzip_deflate;
            (got.response.map(|r| net::shown_response(r, unpack))).ok_or(why)
        };
        let [left, right] = send_all(&sent, times, &stop, &done, &send)?;
        let result = compare::masked(&left, &right);
        let first = |answers: Vec<Vec<u8>>| answers.into_iter().next().unwrap_or_default();
        Ok(Answers {
            items,
            result,
            first: (first(left), first(right)),
        })
    });
    app.comparer.masked.run = Some(run);
}

/// Draw the window, and hand a finished comparison to the Comparer.
pub fn window(app: &mut App, ctx: &egui::Context) {
    let finished = (app.comparer.masked.run.as_mut()).and_then(|run| run.job.take());
    match finished {
        Some(Ok(answers)) => {
            app.comparer.masked.close();
            app.comparer.show_masked(answers);
        }
        Some(Err(why)) => {
            app.comparer.masked.run = None;
            feedback::toast(feedback::Level::Error, format!("Masked compare: {why}"));
        }
        None => {}
    }
    let Some(pair) = &mut app.comparer.masked.asked else {
        return;
    };
    let run = &app.comparer.masked.run;
    let (mut open, mut go, mut halt) = (true, false, false);
    crate::dialog::window("Compare masked responses")
        .default_pos(theme::window_pos(ctx))
        .resizable(false)
        .default_width(560.0)
        .show_dialog(ctx, &mut open, |ui| {
            ui.label("Sends the two requests several times and compares the answers. What is different in every answer to the same request, as a date or a token, is greyed out.");
            ui.add_space(6.0);
            for (item, sent) in [pair.items.0, pair.items.1].iter().zip(&pair.sent) {
                ui.label(RichText::new(format!("#{}  {}", item + 1, sent.line())).monospace());
            }
            ui.add_space(6.0);
            ui.add_enabled_ui(run.is_none(), |ui| {
                ui.horizontal(|ui| {
                    ui.label("Send each");
                    ui.add(egui::DragValue::new(&mut pair.times).range(TIMES));
                    ui.label("times.");
                    let total = 2 * pair.times;
                    ui.label(RichText::new(format!("{total} requests in all.")).strong());
                });
                if !pair.sent.iter().all(Sent::is_safe) {
                    let methods: Vec<String> = (pair.sent.iter())
                        .filter(|sent| !sent.is_safe())
                        .map(Sent::method)
                        .collect();
                    ui.checkbox(
                        &mut pair.anyway,
                        format!(
                            "Send {} again, although it may change something on the server",
                            methods.join(" and ")
                        ),
                    );
                }
            });
            ui.add_space(6.0);
            ui.horizontal(|ui| match run {
                Some(run) => {
                    let done = run.done.load(Ordering::SeqCst);
                    ui.spinner();
                    ui.label(format!("{done} of {} sent", run.total));
                    halt = ui.button("Stop").clicked();
                }
                None => {
                    let allowed = pair.anyway || pair.sent.iter().all(Sent::is_safe);
                    let label = format!("Send {} requests", 2 * pair.times);
                    go = (ui.add_enabled(allowed, egui::Button::new(label))).clicked();
                }
            });
        });
    if halt {
        app.comparer.masked.run = None;
    }
    if !open {
        app.comparer.masked.close();
    } else if go {
        start(app, ctx);
    }
    if app.comparer.masked.run.is_some() {
        ctx.request_repaint_after(std::time::Duration::from_millis(200));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::background_job::tests::wait_for;
    use std::io::{Read, Write};

    fn sent(method: &str, port: u16, path: &str) -> Sent {
        Sent {
            request: format!(
                "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
            )
            .into_bytes(),
            host: "127.0.0.1".into(),
            port,
            https: false,
            tab: None,
        }
    }

    /// A request out of the traffic is sent again as it was, whatever it has
    /// that looks like a tag; the user's tags in a Repeater tab work.
    #[test]
    fn a_tag_in_a_request_from_the_traffic_is_text() {
        let shared = net::Shared::in_memory();
        let mut settings = webprobe_core::tool_settings::get(&shared);
        settings.repeater_expand_tags = true;
        webprobe_core::tool_settings::set(&shared, settings);
        let mut sent = sent("GET", 80, "/<@uppercase>a</@uppercase>");
        let goes = |sent: &Sent| {
            let text = to_send(&shared, sent);
            let made = tags::traffic::prepare_tab(&shared, sent.tab, &text, false).unwrap();
            made.unwrap_or_else(|| text.into_owned())
        };
        assert_eq!(goes(&sent), sent.request);
        sent.tab = Some(7);
        assert!(goes(&sent).starts_with(b"GET /A HTTP/1.1"));
    }

    #[test]
    fn they_are_sent_in_turns_until_one_fails_or_the_user_stops() {
        let pair = [sent("GET", 1, "/a"), sent("GET", 1, "/b")];
        let (stop, done) = (AtomicBool::new(false), AtomicUsize::new(0));
        let order = std::cell::RefCell::new(String::new());
        let send = |sent: &Sent| {
            order.borrow_mut().push(char::from(sent.request[5]));
            Ok(vec![sent.request[5]])
        };
        let [a, b] = send_all(&pair, 3, &stop, &done, &send).unwrap();
        assert_eq!((a.len(), b.len()), (3, 3));
        assert_eq!(*order.borrow(), "ababab");
        assert_eq!(done.load(Ordering::SeqCst), 6);

        let done = AtomicUsize::new(0);
        let one = |_: &Sent| {
            stop.store(true, Ordering::SeqCst);
            Ok(Vec::new())
        };
        assert!(send_all(&pair, 3, &stop, &done, &one).is_err());
        assert_eq!(done.load(Ordering::SeqCst), 1, "none after the stop");
        let (stop, done) = (AtomicBool::new(false), AtomicUsize::new(0));
        let fails = |_: &Sent| Err("refused".to_string());
        assert_eq!(
            send_all(&pair, 3, &stop, &done, &fails).unwrap_err(),
            "refused"
        );
    }

    /// The whole way: the question, the count, and a result in which only the
    /// role differs. A POST is not sent before the user has agreed.
    #[test]
    fn what_varies_between_the_answers_is_no_difference() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let counted = hits.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let mut got = Vec::new();
                let mut buf = [0; 1024];
                while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut buf) {
                        Ok(n) if n > 0 => got.extend_from_slice(&buf[..n]),
                        _ => break,
                    }
                }
                let n = counted.fetch_add(1, Ordering::SeqCst);
                let admin = got.windows(6).any(|w| w == b"/admin");
                let role = if admin { "admin" } else { "guest" };
                let body = format!("token tok{n} role {role}");
                let head = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length";
                let _ = write!(stream, "{head}: {}\r\n\r\n{body}", body.len());
            }
        });
        let ctx = egui::Context::default();
        let mut app = App::new(net::Shared::in_memory());
        let frame = |app: &mut App, click: Option<&str>| -> Vec<String> {
            let mut texts = Vec::new();
            let mut events = Vec::new();
            for step in 0..4 {
                let raw = egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(1200.0, 800.0),
                    )),
                    events: std::mem::take(&mut events),
                    ..Default::default()
                };
                let out = ctx.run_ui(raw, |ui| window(app, ui.ctx()));
                texts.clear();
                for cs in &out.shapes {
                    if let egui::epaint::Shape::Text(t) = &cs.shape {
                        texts.push(t.galley.text().to_string());
                        if step > 0
                            && step < 3
                            && click.is_some_and(|c| t.galley.text().starts_with(c))
                        {
                            let pos = t.visual_bounding_rect().center();
                            events.push(egui::Event::PointerMoved(pos));
                            events.push(egui::Event::PointerButton {
                                pos,
                                button: egui::PointerButton::Primary,
                                pressed: step == 1,
                                modifiers: Default::default(),
                            });
                        }
                    }
                }
                out.drop_without_applying_deltas();
            }
            texts
        };
        app.comparer.masked.ask(
            (0, 1),
            sent("POST", port, "/user"),
            sent("GET", port, "/admin"),
        );
        let texts = frame(&mut app, Some("Send 6 requests"));
        assert!(texts.iter().any(|t| t == "6 requests in all."), "{texts:?}");
        assert!(texts.iter().any(|t| t.starts_with("Send POST again")));
        assert!(app.comparer.masked.run.is_none(), "not without agreeing");
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        frame(&mut app, Some("Send POST again"));
        frame(&mut app, Some("Send 6 requests"));
        wait_for(|| {
            frame(&mut app, None);
            app.comparer.result.is_some().then_some(())
        });
        assert_eq!(hits.load(Ordering::SeqCst), 6);
        assert_eq!(app.comparer.result.as_ref().unwrap().differences, 1);
        assert!(app.comparer.is_masked() && app.comparer.masked.asked.is_none());
        assert_eq!(app.comparer.window.map(|w| (w.0, w.1)), Some((0, 1)));
    }
}
