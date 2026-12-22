//! #517: the draggable dividers between panes (Burp's split panes), shared
//! by Proxy history, Repeater and the Target site map.

use crate::theme;
use eframe::egui;

/// A draggable vertical divider at `x` between two side-by-side panes.
/// `frac` is the left pane's share of `total` width, kept within
/// 0.15..0.85. The handle is 6 px wide around `x`; it shows the resize
/// cursor and an orange line while hovered or dragged. AccessKit sees a
/// `Splitter` named `id`.
pub(crate) fn vsplit_handle(
    ui: &mut egui::Ui,
    id: &str,
    x: f32,
    y: std::ops::RangeInclusive<f32>,
    frac: &mut f32,
    total: f32,
) -> egui::Response {
    let rect = egui::Rect::from_x_y_ranges((x - 3.0)..=(x + 3.0), y);
    let drag = ui.interact(rect, egui::Id::unique(("vsplit", id)), egui::Sense::drag());
    if drag.dragged() && total > 0.0 {
        *frac = (*frac + drag.drag_delta().x / total).clamp(0.15, 0.85);
    }
    if drag.hovered() || drag.dragged() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::ResizeHorizontal);
        ui.painter()
            .vline(x, rect.y_range(), egui::Stroke::new(2.0, theme::accent()));
    }
    drag.widget_info(|| egui::WidgetInfo::labeled(egui::accesskit::Role::Splitter, true, id));
    drag
}

/// A draggable divider at `y` between a pane and the one under it. `frac` is
/// the upper pane's share of `total` height, kept within 0.15..0.85; the
/// handle is as [`vsplit_handle`]'s, turned.
pub(crate) fn hsplit_handle(
    ui: &mut egui::Ui,
    id: &str,
    y: f32,
    x: std::ops::RangeInclusive<f32>,
    frac: &mut f32,
    total: f32,
) -> egui::Response {
    let rect = egui::Rect::from_x_y_ranges(x, (y - 3.0)..=(y + 3.0));
    let drag = ui.interact(rect, egui::Id::unique(("hsplit", id)), egui::Sense::drag());
    if drag.dragged() && total > 0.0 {
        *frac = (*frac + drag.drag_delta().y / total).clamp(0.15, 0.85);
    }
    let active = drag.hovered() || drag.dragged();
    if active {
        ui.ctx().set_cursor_icon(egui::CursorIcon::ResizeVertical);
    }
    let (width, colour) = if active {
        (2.0, theme::accent())
    } else {
        (1.0, theme::line())
    };
    ui.painter()
        .hline(rect.x_range(), y, egui::Stroke::new(width, colour));
    drag.widget_info(|| egui::WidgetInfo::labeled(egui::accesskit::Role::Splitter, true, id));
    drag
}

/// A draggable horizontal divider across the available width: `split` is
/// the height of the pane below it, kept between 90 px and `total` less
/// 140 px. Dragging it down shrinks the pane above (the table) and grows the
/// pane below (the message pane). It shows the resize cursor and an orange
/// grip while hovered or dragged; AccessKit sees a `Splitter` named `id`.
pub(crate) fn hsplitter(
    ui: &mut egui::Ui,
    id: &str,
    split: &mut f32,
    total: f32,
) -> egui::Response {
    let (rect, _) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), 7.0), egui::Sense::hover());
    let drag = ui.interact(
        rect,
        ui.scope_id().with(("splitter", id)),
        egui::Sense::drag(),
    );
    if drag.dragged() {
        let next = *split - drag.drag_delta().y;
        *split = next.clamp(90.0, (total - 140.0).max(90.0));
    }
    let active = drag.dragged() || drag.hovered();
    if active {
        ui.ctx().set_cursor_icon(egui::CursorIcon::ResizeVertical);
    }
    let y = rect.center().y;
    ui.painter().rect_filled(
        egui::Rect::from_min_size(
            egui::pos2(rect.left(), y - 0.5),
            egui::vec2(rect.width(), 1.0),
        ),
        egui::CornerRadius::ZERO,
        if active {
            theme::accent()
        } else {
            theme::line()
        },
    );
    if active {
        ui.painter().rect_filled(
            egui::Rect::from_min_size(
                egui::pos2(rect.center().x - 14.0, y - 1.5),
                egui::vec2(28.0, 3.0),
            ),
            egui::CornerRadius::same(2),
            theme::accent(),
        );
    }
    drag.widget_info(|| egui::WidgetInfo::labeled(egui::accesskit::Role::Splitter, true, id));
    drag
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Press at `from`, move by `by` in steps, release: one frame per step.
    fn drag(
        ctx: &egui::Context,
        from: egui::Pos2,
        by: egui::Vec2,
        mut draw: impl FnMut(&mut egui::Ui),
    ) {
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(800.0, 600.0));
        let button = |pos, pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Default::default(),
        };
        let to = from + by;
        let mut frames = vec![
            vec![],
            vec![egui::Event::PointerMoved(from)],
            vec![button(from, true)],
        ];
        for i in 1..=4 {
            frames.push(vec![egui::Event::PointerMoved(
                from + by * (i as f32 / 4.0),
            )]);
        }
        frames.push(vec![button(to, false)]);
        frames.push(vec![]);
        for events in frames {
            let raw = egui::RawInput {
                screen_rect: Some(screen),
                events,
                ..Default::default()
            };
            ctx.run_ui(raw, |ui| {
                egui::CentralPanel::default().show(ui, |ui| draw(ui));
            })
            .drop_without_applying_deltas();
        }
    }

    /// Dragging the vertical divider 40 px right on a 400 px row gives the
    /// left pane 10% more; dragging far past the edge stops at 85%.
    #[test]
    fn the_vertical_divider_moves_with_the_drag_and_stops_at_its_limit() {
        let ctx = egui::Context::default();
        let mut frac = 0.5_f32;
        let draw = |ui: &mut egui::Ui, frac: &mut f32| {
            let x = 100.0 + 400.0 * *frac;
            vsplit_handle(ui, "t", x, 50.0..=300.0, frac, 400.0);
        };
        drag(
            &ctx,
            egui::pos2(300.0, 100.0),
            egui::vec2(40.0, 0.0),
            |ui| draw(ui, &mut frac),
        );
        assert!((frac - 0.6).abs() < 0.01, "40 px of 400 is 10%: {frac}");
        let x = 100.0 + 400.0 * frac;
        drag(&ctx, egui::pos2(x, 100.0), egui::vec2(600.0, 0.0), |ui| {
            draw(ui, &mut frac)
        });
        assert!(
            (frac - 0.85).abs() < 1e-4,
            "the left pane stops at 85%: {frac}"
        );
    }

    /// Dragging the horizontal divider up by 50 px grows the pane below it
    /// by 50 px; it never leaves less than 90 px below.
    #[test]
    fn the_horizontal_divider_grows_the_pane_below_when_dragged_up() {
        let ctx = egui::Context::default();
        let mut split = 200.0_f32;
        let mut at = egui::Rect::NOTHING;
        let draw = |ui: &mut egui::Ui, split: &mut f32, at: &mut egui::Rect| {
            ui.add_space(150.0);
            *at = hsplitter(ui, "t", split, 500.0).rect;
        };
        drag(&ctx, egui::pos2(-10.0, -10.0), egui::Vec2::ZERO, |ui| {
            draw(ui, &mut split, &mut at)
        });
        let start = at.center();
        assert!(at.is_positive(), "the divider was laid out");
        drag(&ctx, start, egui::vec2(0.0, -50.0), |ui| {
            draw(ui, &mut split, &mut at)
        });
        assert!((split - 250.0).abs() < 0.5, "50 px more below: {split}");
        drag(&ctx, start, egui::vec2(0.0, 400.0), |ui| {
            draw(ui, &mut split, &mut at)
        });
        assert_eq!(split, 90.0, "the pane below keeps 90 px");
    }
}
