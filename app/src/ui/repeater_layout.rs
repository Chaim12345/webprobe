//! Where Repeater's request and response stand: side by side, one above the
//! other, or one at a time. Whatever the window's size and the messages'
//! content, no pane is pushed out of the window.

use super::*;
use crate::tool_state::{Arrangement, Pane};
use egui_extras::{Size, StripBuilder};

/// The Inspector, the notes or the custom actions.
pub(crate) const SIDE_WIDTH: f32 = 330.0;
/// The rail that opens them.
pub(crate) const DOCK_WIDTH: f32 = 32.0;
/// What a pane's own controls need.
const PANE_WIDTH: f32 = 300.0;

impl Arrangement {
    fn label(self) -> &'static str {
        match self {
            Self::Columns => "Request and response side by side",
            Self::Rows => "Request above response",
            Self::OneAtATime => "Request or response, one at a time",
        }
    }

    fn icon(self) -> &'static str {
        match self {
            Self::Columns => theme::icon::COLUMNS,
            Self::Rows => theme::icon::ROWS,
            Self::OneAtATime => theme::icon::SQUARE,
        }
    }
}

/// What a window has room for.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Room {
    pub arrangement: Arrangement,
    pub side: bool,
}

/// The messages come first: in a narrow window the panes go one above the
/// other, and in a very narrow one the side panel is left out.
pub(crate) fn fit(wanted: Arrangement, width: f32, side: bool) -> Room {
    let side = side && width - DOCK_WIDTH - SIDE_WIDTH >= PANE_WIDTH;
    let panes = width - DOCK_WIDTH - if side { SIDE_WIDTH } else { 0.0 };
    let arrangement = match wanted {
        Arrangement::Columns if panes < 2.0 * PANE_WIDTH => Arrangement::Rows,
        wanted => wanted,
    };
    Room { arrangement, side }
}

/// The three buttons that choose the arrangement, drawn from the right.
pub(crate) fn buttons(ui: &mut Ui, chosen: &mut Arrangement) {
    for arrangement in Arrangement::ALL.into_iter().rev() {
        let icon = RichText::new(arrangement.icon()).size(15.0);
        let button = ui
            .selectable_label(*chosen == arrangement, icon)
            .on_hover_text(arrangement.label());
        button.widget_info(|| {
            egui::WidgetInfo::selected(
                egui::accesskit::Role::RadioButton,
                true,
                *chosen == arrangement,
                arrangement.label(),
            )
        });
        if button.clicked() {
            *chosen = arrangement;
        }
    }
}

/// Draw the request and the response in this arrangement.
pub(crate) fn panes(
    app: &mut App,
    ui: &mut Ui,
    arrangement: Arrangement,
    mut draw: impl FnMut(&mut App, &mut Ui, Pane),
) {
    let area = ui.available_rect_before_wrap();
    let line = egui::Stroke::new(1.0, theme::line());
    match arrangement {
        Arrangement::Columns => {
            let left = share(app.repeater.split, area.width(), 200.0);
            let mut edge = area.left() + left;
            StripBuilder::new(ui)
                .clip(true)
                .size(Size::exact(left))
                .size(Size::remainder())
                .horizontal(|mut strip| {
                    strip.cell(|ui| draw(app, ui, Pane::Request));
                    strip.cell(|ui| {
                        let r = ui.max_rect();
                        edge = r.left();
                        ui.painter().vline(edge, r.y_range(), line);
                        draw(app, ui, Pane::Response);
                    });
                });
            crate::widgets::vsplit_handle(
                ui,
                "rep_split",
                edge,
                area.y_range().into(),
                &mut app.repeater.split,
                area.width(),
            );
        }
        Arrangement::Rows => {
            let top = share(app.repeater.split, area.height(), 120.0);
            let mut edge = area.top() + top;
            StripBuilder::new(ui)
                .clip(true)
                .size(Size::exact(top))
                .size(Size::remainder())
                .vertical(|mut strip| {
                    strip.cell(|ui| draw(app, ui, Pane::Request));
                    strip.cell(|ui| {
                        let r = ui.max_rect();
                        edge = r.top();
                        ui.painter().hline(r.x_range(), edge, line);
                        draw(app, ui, Pane::Response);
                    });
                });
            crate::widgets::row_split_handle(
                ui,
                "rep_split_rows",
                edge,
                area.x_range().into(),
                &mut app.repeater.split,
                area.height(),
            );
        }
        Arrangement::OneAtATime => {
            ui.horizontal(|ui| {
                ui.add_space(10.0);
                for (pane, label) in [(Pane::Request, "Request"), (Pane::Response, "Response")] {
                    ui.selectable_value(&mut app.repeater.front, pane, label);
                }
            });
            let front = app.repeater.front;
            draw(app, ui, front);
        }
    }
}

/// The first pane's part of `total`, with at least `least` for each pane
/// where there is room for it.
fn share(split: f32, total: f32, least: f32) -> f32 {
    let least = least.min(total / 2.0);
    (total * split).clamp(least, total - least)
}

#[cfg(test)]
mod tests {
    use super::*;

    const WIDTHS: [f32; 7] = [500.0, 640.0, 760.0, 900.0, 1100.0, 1400.0, 1920.0];

    /// The text drawn inside the window and not cut off, with its place.
    fn seen(app: &mut App, ctx: &egui::Context, size: egui::Vec2) -> Vec<(String, egui::Rect)> {
        fn walk(shape: &egui::Shape, clip: egui::Rect, out: &mut Vec<(String, egui::Rect)>) {
            match shape {
                egui::Shape::Text(t) => {
                    let place = t.visual_bounding_rect();
                    if clip.expand(1.0).contains_rect(place) {
                        out.push((t.galley.text().to_string(), place));
                    }
                }
                egui::Shape::Vec(shapes) => shapes.iter().for_each(|s| walk(s, clip, out)),
                _ => {}
            }
        }
        let window = egui::Rect::from_min_size(egui::Pos2::ZERO, size);
        let mut texts = Vec::new();
        // The first frames measure; the last one is what stays on screen.
        for _ in 0..4 {
            let raw = egui::RawInput {
                screen_rect: Some(window),
                ..Default::default()
            };
            let out = ctx.run_ui(raw, |ui| {
                egui::CentralPanel::default().show(ui, |ui| repeater(app, ui));
            });
            texts.clear();
            for s in &out.shapes {
                walk(&s.shape, s.clip_rect.intersect(window), &mut texts);
            }
            out.drop_without_applying_deltas();
        }
        texts
    }

    fn app_with_long_messages() -> App {
        let app = App::new(net::Shared::in_memory());
        let long = "abcdefghij".repeat(300);
        {
            let mut reps = app.shared.repeaters.lock();
            reps[0].host = "a.test".into();
            reps[0].request = format!(
                "POST /graphql?x={long} HTTP/1.1\r\nHost: a.test\r\n\
                 Content-Type: application/json\r\n\r\n{{\"query\":\"query A {{ {long} }}\"}}"
            );
            let response = format!("HTTP/1.1 200 OK\r\nX-Long: {long}\r\n\r\n{long}");
            reps[0].response = Some(response.into_bytes().into());
        }
        app
    }

    /// Both messages stay in the window at every width, with every
    /// arrangement, with the side panel open or not, and in every view.
    #[test]
    fn no_message_is_pushed_out_of_the_window() {
        let mut app = app_with_long_messages();
        let ctx = egui::Context::default();
        for width in WIDTHS {
            for arrangement in Arrangement::ALL {
                for dock in [0, 2] {
                    for view in [0, 1, 2] {
                        app.repeater.arrangement = arrangement;
                        app.repeater.front = Pane::Response;
                        app.detail.dock_sel = dock;
                        app.repeater.req_pane.view = view;
                        app.repeater.resp_pane.view = view;
                        let texts = seen(&mut app, &ctx, egui::vec2(width, 700.0));
                        let what = format!("{width} {arrangement:?} dock {dock} view {view}");
                        let has = |text: &str| texts.iter().any(|(t, _)| t == text);
                        assert!(has("Response"), "{what}: no response");
                        // The last tab of the response's own.
                        assert!(has("Render"), "{what}: the response is cut off");
                        assert!(has("Request"), "{what}: no request");
                    }
                }
            }
        }
    }

    #[test]
    fn a_narrow_window_stacks_the_panes_before_it_drops_the_side_panel() {
        let room = |width, side| {
            let room = fit(Arrangement::Columns, width, side);
            (room.arrangement, room.side)
        };
        assert_eq!(room(1400.0, true), (Arrangement::Columns, true));
        assert_eq!(room(900.0, true), (Arrangement::Rows, true));
        assert_eq!(room(900.0, false), (Arrangement::Columns, false));
        assert_eq!(room(640.0, true), (Arrangement::Columns, false));
        assert_eq!(room(500.0, true), (Arrangement::Rows, false));
        for wanted in [Arrangement::Rows, Arrangement::OneAtATime] {
            assert_eq!(fit(wanted, 1400.0, true).arrangement, wanted);
        }
    }

    #[test]
    fn a_project_keeps_the_arrangement() {
        for arrangement in Arrangement::ALL {
            assert_eq!(Arrangement::from_id(arrangement.id()), Some(arrangement));
        }
        let mut app = app_with_long_messages();
        app.repeater.arrangement = Arrangement::Rows;
        let data = crate::project_io::project_snapshot(&mut app);
        assert_eq!(data.layout.rep_arrangement.as_deref(), Some("rows"));
        let mut opened = App::new(net::Shared::in_memory());
        crate::project_io::apply_project(&mut opened, &data, true);
        assert_eq!(opened.repeater.arrangement, Arrangement::Rows);
    }

    /// A project saved when an agent's tabs had only the request: opened, they
    /// show what the history has.
    #[test]
    fn an_opened_project_shows_the_answers_of_an_agents_tabs() {
        let request = "GET /a HTTP/1.1\r\nHost: a.test\r\n\r\n";
        let mut app = App::new(net::Shared::in_memory());
        app.shared.history.push(net::HistEntry {
            id: 5,
            method: "GET".into(),
            host: "a.test".into(),
            port: 80,
            path: "/a".into(),
            req_raw: request.as_bytes().to_vec().into(),
            resp_raw: Some(b"HTTP/1.1 200 OK\r\n\r\nyes".to_vec().into()),
            ..Default::default()
        });
        let id = {
            let mut reps = app.shared.repeaters.lock();
            (reps[0].host, reps[0].port, reps[0].https) = ("a.test".into(), 80, false);
            reps[0].request = request.into();
            reps[0].id
        };
        net::made_tabs::restore(&app.shared, id, Some(""));
        let data = crate::project_io::project_snapshot(&mut app);
        assert!(data.repeaters[0].response.is_none());

        let mut opened = App::new(net::Shared::in_memory());
        crate::project_io::apply_project(&mut opened, &data, true);
        let reps = opened.shared.repeaters.lock();
        assert!(reps[0].response.as_deref().unwrap().ends_with(b"yes"));
    }
}
