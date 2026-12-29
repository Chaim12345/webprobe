//! The commands of the menu on a Request or Response view
//! ([`crate::view_menu`]). With text selected, Decoder, Comparer and "Copy to
//! file" take the selection.

use super::{curl_command_of, entry_command, history_url, links_in_response};
use crate::feedback::{Level, toast};
use crate::view_menu::{Asked, side_of};
use crate::{App, net};
use eframe::egui;

/// Do what was picked in a view's menu. Called once a frame.
pub fn run_asked(app: &mut App, ctx: &egui::Context) {
    if let Some(asked) = app.detail.asked.take() {
        run(app, ctx, &asked);
    }
}

fn run(app: &mut App, ctx: &egui::Context, asked: &Asked) {
    let (e, picked, tool) = (&asked.entry, &asked.picked, asked.tool);
    let selection = picked.selection.as_deref().filter(|s| !s.is_empty());
    let shown = || match selection {
        Some(text) => text.as_bytes().to_vec(),
        None if picked.response => side_of(e, true).to_vec(),
        // The request as the tools get it, with its body's own bytes.
        None => crate::sent::Sent::of(e).request,
    };
    match picked.cmd {
        "decoder" => {
            app.decoder.input = shown();
            app.sent_to_tool(crate::nav::Tab::Decoder);
        }
        "comparer" => {
            if selection.is_some() {
                app.comparer.push_bytes(&shown());
            } else {
                super::send_to_comparer(app, e, picked.response);
            }
            toast(Level::Success, "Sent to Comparer");
            app.sent_to_tool(crate::nav::Tab::Comparer);
        }
        "intruder" => {
            entry_command(app, e, "intruder", tool);
            toast(Level::Success, "Sent to Intruder");
        }
        "issue_create" | "issue_add" => {
            use crate::manual_issue_ui::{Pick, open_for_entry_marked};
            let pick = match picked.cmd {
                "issue_create" => Pick::Create,
                _ => Pick::AddTo,
            };
            let request = crate::sent::Sent::of(e).request;
            let marks = match selection {
                Some(s) if !picked.response => crate::repeater_ops::selection_marks(&request, s),
                _ => Vec::new(),
            };
            open_for_entry_marked(app, pick, e, &request, e.resp_raw.as_deref(), &marks);
        }
        "find_refs" => {
            let kind = webprobe_core::search::SearchKind::References;
            crate::search_view::locate(app, kind, history_url(e), String::new());
        }
        "csrf_poc" => app.hist.csrf_poc = Some(super::csrf_poc_html(e)),
        "guess_params" => (app.eng.guess).open_for(e.https, &e.host, e.port, &e.req_raw),
        "copy_url" => ctx.copy_text(history_url(e)),
        "copy_curl" => ctx.copy_text(curl_command_of(e)),
        "copy_links" => ctx.copy_text(links_in_response(e)),
        "copy_file" => {
            let what = match (selection, picked.response) {
                (Some(_), _) => "selection.txt",
                (None, false) => "request.txt",
                (None, true) => "response.txt",
            };
            crate::save_as::ask(vec![(what.to_string(), shown())]);
        }
        "save_item" => crate::save_as::ask(vec![super::saved_item(e)]),
        link if link.starts_with('/') => {
            let id = net::offer_browser_request(&app.shared, e.clone());
            let title = if link.starts_with("/show") {
                "Show response in browser"
            } else if link.ends_with("original") {
                "Request in browser (original session)"
            } else {
                "Request in browser"
            };
            let link = net::browser_link(&app.shared, &link.replace("{}", &id.to_string()));
            app.hist.browser_url = Some((title.into(), link));
        }
        cmd => entry_command(app, e, cmd, tool),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nav::Tab;
    use crate::view_menu::{Picked, exchange};
    use eframe::egui::Ui;

    const REQUEST: &[u8] = b"GET /a?x=1 HTTP/1.1\r\nHost: h.test:9001\r\n\r\n";
    const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\ntoken=c2Vj!";

    fn seen() -> net::HistEntry {
        let e = exchange("h.test", 9001, false, REQUEST, Some(RESPONSE));
        net::HistEntry { id: 1, ..e }
    }

    fn app() -> App {
        let app = App::new(net::Shared::in_memory());
        app.shared.history.push(seen());
        app
    }

    /// One frame of `draw`: every text painted, with its centre.
    fn frame(
        app: &mut App,
        ctx: &egui::Context,
        draw: fn(&mut App, &mut Ui),
        events: Vec<egui::Event>,
    ) -> Vec<(String, egui::Pos2)> {
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1500.0, 1000.0));
        let raw = egui::RawInput {
            screen_rect: Some(screen),
            events,
            ..Default::default()
        };
        let out = ctx.run_ui(raw, |ui| {
            draw(app, ui);
            run_asked(app, ui.ctx());
        });
        let texts = (out.shapes.iter())
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t) => Some((
                    t.galley.text().to_string(),
                    t.visual_bounding_rect().center(),
                )),
                _ => None,
            })
            .collect();
        out.drop_without_applying_deltas();
        texts
    }

    /// Click the text that holds `label`; what the frame after shows.
    fn click(
        app: &mut App,
        ctx: &egui::Context,
        draw: fn(&mut App, &mut Ui),
        label: &str,
        button: egui::PointerButton,
    ) -> Vec<(String, egui::Pos2)> {
        frame(app, ctx, draw, vec![]);
        let texts = frame(app, ctx, draw, vec![]);
        let at = (texts.iter())
            .find(|(t, _)| t.contains(label))
            .unwrap_or_else(|| panic!("{label:?} is not painted: {texts:?}"))
            .1;
        frame(app, ctx, draw, vec![egui::Event::PointerMoved(at)]);
        for pressed in [true, false] {
            let press = egui::Event::PointerButton {
                pos: at,
                button,
                pressed,
                modifiers: Default::default(),
            };
            frame(app, ctx, draw, vec![press]);
        }
        frame(app, ctx, draw, vec![]);
        frame(app, ctx, draw, vec![])
    }

    /// Right-click `text` in a view and pick `item`.
    fn pick(app: &mut App, draw: fn(&mut App, &mut Ui), text: &str, item: &str) {
        let ctx = egui::Context::default();
        click(app, &ctx, draw, text, egui::PointerButton::Secondary);
        click(app, &ctx, draw, item, egui::PointerButton::Primary);
    }

    fn last_tab(app: &App) -> (String, u16, bool, String) {
        let tabs = app.shared.repeaters.lock();
        let t = tabs.last().unwrap();
        (t.host.clone(), t.port, t.https, t.request.clone())
    }

    #[test]
    fn a_history_response_goes_to_the_other_tools() {
        let mut app = app();
        app.hist.sel = Some(1);
        pick(
            &mut app,
            crate::ui::detail,
            "Content-Length",
            "Send to Decoder",
        );
        assert!(app.shell.arrivals.contains(&Tab::Decoder));
        assert_eq!(app.decoder.input, RESPONSE);
        pick(
            &mut app,
            crate::ui::detail,
            "Content-Length",
            "Send to Repeater",
        );
        let (host, port, https, request) = last_tab(&app);
        assert_eq!((host.as_str(), port, https), ("h.test", 9001, false));
        assert!(request.starts_with("GET /a?x=1 HTTP/1.1"), "{request}");
    }

    #[test]
    fn an_organizer_message_has_the_menu() {
        let mut app = app();
        crate::ui::add_to_organizer(&app, &seen(), "Proxy");
        app.org.sel = Some(app.shared.organizer().lock().items[0].id);
        pick(
            &mut app,
            crate::ui::organizer_view,
            "Content-Length",
            "Send to Decoder",
        );
        assert_eq!(app.decoder.input, RESPONSE);
    }

    #[test]
    fn the_response_in_repeater_goes_to_the_comparer() {
        let mut app = app();
        crate::ui::send_entry_to_repeater(&mut app, &seen());
        {
            let mut tabs = app.shared.repeaters.lock();
            tabs.last_mut().unwrap().response = Some(RESPONSE.to_vec().into());
        }
        let before = app.comparer.items.len();
        pick(
            &mut app,
            crate::ui::repeater,
            "Content-Length",
            "Send to Comparer",
        );
        assert_eq!(app.comparer.items.len(), before + 1);
    }

    /// An issue names its host only: its request goes to the port and scheme
    /// the traffic was seen on.
    #[test]
    fn an_issues_request_goes_to_repeater_with_its_service() {
        fn show(app: &mut App, ui: &mut Ui) {
            let issue = app.shared.issues.lock()[0].clone();
            crate::issue_view::issue_detail(app, ui, &issue, "Low", egui::Color32::RED);
        }
        let mut app = app();
        let evidence = webprobe_core::scan::ScanEvidence {
            request: REQUEST.into(),
            response: Some(RESPONSE.into()),
            request_marks: Vec::new(),
            response_marks: Vec::new(),
        };
        app.shared.issues.lock().push(crate::scan::ScanIssue {
            id: 5,
            host: "h.test".into(),
            path: "/a".into(),
            evidence: vec![evidence],
            ..Default::default()
        });
        app.detail.issue_tab = 1;
        pick(&mut app, show, "h.test:9001", "Send to Repeater");
        let (host, port, https, _) = last_tab(&app);
        assert_eq!((host.as_str(), port, https), ("h.test", 9001, false));
    }

    #[test]
    fn a_selection_is_what_decoder_comparer_and_a_file_get() {
        let mut app = app();
        let ctx = egui::Context::default();
        let asked = |cmd, response, selection: Option<&str>| Asked {
            picked: Picked {
                cmd,
                response,
                selection: selection.map(str::to_string),
            },
            entry: seen(),
            tool: "Proxy",
        };
        run(&mut app, &ctx, &asked("decoder", true, Some("c2Vj")));
        assert_eq!(app.decoder.input, b"c2Vj");
        run(&mut app, &ctx, &asked("decoder", false, None));
        assert_eq!(app.decoder.input, REQUEST);
        assert!(!app.shell.arrivals.contains(&Tab::Comparer));
        run(&mut app, &ctx, &asked("comparer", true, Some("c2Vj")));
        assert!(app.shell.arrivals.contains(&Tab::Comparer));
        assert_eq!(app.comparer.items.last().unwrap(), "c2Vj");
    }
}
