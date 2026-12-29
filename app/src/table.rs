// Shared data table (M-02): sortable, filterable and virtualized, used by the
// Proxy, Target, Scanner, Intruder and Collaborator tabs.
//
// Rows are rendered lazily through `egui::ScrollArea::show_rows`, so a 10k-row
// history costs only the visible window.

use eframe::egui::{self, RichText, Ui};

use crate::theme;

/// One column description. The label is owned, so a Bambda custom column can
/// carry the script's name.
pub struct Column {
    pub label: String,
    pub width: f32,
    pub align_right: bool,
}

impl Column {
    pub fn new(label: impl Into<String>, width: f32) -> Self {
        Self {
            label: label.into(),
            width,
            align_right: false,
        }
    }
    pub fn right(label: impl Into<String>, width: f32) -> Self {
        Self {
            label: label.into(),
            width,
            align_right: true,
        }
    }
}

/// Per-table UI state (sort column/direction, filter text). Owned by the caller
/// so it survives frames.
#[derive(Clone)]
pub struct TableState {
    pub sort_col: usize,
    pub sort_asc: bool,
    /// The owner applies `sort_rows` to this table. Without it a header
    /// click does nothing and no arrow is drawn: a header that moves an
    /// arrow over unsorted rows claims an order that is not there.
    pub sortable: bool,
    pub filter: String,
    /// Per-column widths, overriding `Column::width` once the user has dragged a
    /// divider. Empty means "use the defaults".
    pub widths: Vec<f32>,
    /// Columns the user switched off in the column chooser.
    pub hidden: Vec<bool>,
    /// Whether the column chooser is expanded.
    pub chooser_open: bool,
    /// Caller-provided empty-body message (#700), replacing the generic
    /// "no matching entries" when the table has no rows to show. The owner
    /// recomputes it per frame from its own counts.
    pub empty_message: Option<String>,
    /// Label for an action button under `empty_message` (for example
    /// "Show all items"); a click is reported through `table_body`'s return.
    pub empty_action: Option<String>,
    /// A row (index into the rows shown) to scroll into view on the next
    /// draw, set when the keyboard moves the selection; taken when used.
    pub reveal_row: Option<usize>,
    /// The table has the keyboard: the last press landed on its body, in
    /// its own layer (not a window above it). Navigation keys act only then.
    pub has_keys: bool,
    /// Rows that fit in the body as last drawn: what Page Up/Down moves.
    pub page_rows: usize,
    /// Where the body was scrolled to when last drawn (see `settle_on_row`).
    pub scrolled_to: f32,
}

impl Default for TableState {
    fn default() -> Self {
        Self {
            sort_col: usize::MAX,
            sort_asc: false,
            sortable: false,
            filter: String::new(),
            widths: Vec::new(),
            hidden: Vec::new(),
            chooser_open: false,
            empty_message: None,
            empty_action: None,
            reveal_row: None,
            has_keys: false,
            page_rows: 0,
            scrolled_to: 0.0,
        }
    }
}

impl TableState {
    /// The column widths and visibility, for the row cells: the state
    /// itself is being edited by the header while the rows are drawn.
    /// Cells drawn against a default state ignored a resized or hidden
    /// column, and the header moved alone.
    pub fn view(&self) -> TableState {
        TableState {
            widths: self.widths.clone(),
            hidden: self.hidden.clone(),
            ..TableState::default()
        }
    }

    pub fn new() -> Self {
        Self::default()
    }
    /// State for a table whose owner sorts its rows with `sort_rows`.
    pub fn sorted() -> Self {
        Self {
            sortable: true,
            ..Self::default()
        }
    }

    pub fn width_of(&self, columns: &[Column], idx: usize) -> f32 {
        self.widths
            .get(idx)
            .copied()
            .unwrap_or_else(|| columns[idx].width)
    }

    pub fn is_visible(&self, idx: usize) -> bool {
        self.hidden.get(idx).copied().unwrap_or(true)
    }

    pub fn visible_indices(&self, columns: &[Column]) -> Vec<usize> {
        (0..columns.len()).filter(|&i| self.is_visible(i)).collect()
    }
}

/// Column chooser: a button that expands into one checkbox per column, like
/// Burp's table header menu. The open/closed state lives in `TableState` so it
/// survives frames, and the whole control is one horizontal row so it never
/// claims vertical space it does not use.
pub fn column_chooser(ui: &mut Ui, columns: &[Column], state: &mut TableState) {
    ui.horizontal(|ui| {
        let open = state.chooser_open;
        if ui
            .small_button(if open { "Hide columns" } else { "Columns" })
            .clicked()
        {
            state.chooser_open = !open;
        }
        if state.chooser_open {
            ui.add_space(6.0);
            ui.label(RichText::new("show:").size(12.0).color(theme::ink_hint()));
            for (i, col) in columns.iter().enumerate() {
                let mut on = state.is_visible(i);
                if ui.checkbox(&mut on, &col.label).changed() {
                    // `hidden` stores visibility per column (true = shown).
                    if state.hidden.len() < columns.len() {
                        state.hidden.resize(columns.len(), true);
                    }
                    state.hidden[i] = on;
                }
            }
        }
    });
}

/// Sort rows by `col` (already filtered). Ascending/descending per `asc`.
pub fn sort_rows<R>(rows: &mut [R], state: &TableState, key: impl Fn(&R, usize) -> String) {
    if state.sort_col == usize::MAX || rows.len() < 2 {
        return;
    }
    // The key of each row is built once, not at every comparison: at 50,000
    // rows that is 50,000 strings instead of about 1.6 million (AR-07). Both
    // directions keep equal rows in the order they came in.
    if state.sort_asc {
        rows.sort_by_cached_key(|r| key(r, state.sort_col));
    } else {
        rows.sort_by_cached_key(|r| std::cmp::Reverse(key(r, state.sort_col)));
    }
}

/// Filter rows by a case-insensitive substring over `text`.
pub fn filter_rows<R: Clone>(
    rows: &[R],
    state: &TableState,
    text: impl Fn(&R) -> String,
) -> Vec<R> {
    let needle = state.filter.trim().to_lowercase();
    if needle.is_empty() {
        return rows.to_vec();
    }
    rows.iter()
        .filter(|r| text(r).to_lowercase().contains(&needle))
        .cloned()
        .collect()
}

/// What a column header tells assistive technology: its label, and for the
/// sorted column the direction as its value.
/// Put `fresh` rows into `old`, which [`sort_rows`] already ordered with
/// the same `state` and `key`, giving what sorting all of them would give
/// when the fresh rows came first in the unsorted input (new traffic on
/// top). Each fresh row costs a binary search, not a sort of the table:
/// a sorted table used to be rebuilt for every new row (AR-07).
pub fn merge_sorted_rows<R>(
    old: Vec<R>,
    mut fresh: Vec<R>,
    state: &TableState,
    key: impl Fn(&R, usize) -> String,
) -> Vec<R> {
    if state.sort_col == usize::MAX {
        fresh.extend(old);
        return fresh;
    }
    let (col, asc) = (state.sort_col, state.sort_asc);
    sort_rows(&mut fresh, state, &key);
    // Where each fresh row goes: before the first old row that does not
    // sort ahead of it, so it lands in front of old rows with an equal key.
    let at: Vec<usize> = fresh
        .iter()
        .map(|row| {
            let k = key(row, col);
            old.partition_point(|o| {
                let ord = key(o, col).cmp(&k);
                if asc { ord.is_lt() } else { ord.is_gt() }
            })
        })
        .collect();
    let mut out = Vec::with_capacity(old.len() + fresh.len());
    let mut fresh = fresh.into_iter().zip(at).peekable();
    for (i, row) in old.into_iter().enumerate() {
        while let Some((_, pos)) = fresh.peek() {
            if *pos > i {
                break;
            }
            out.extend(fresh.next().map(|f| f.0));
        }
        out.push(row);
    }
    out.extend(fresh.map(|f| f.0));
    out
}

fn header_info(label: &str, sorted_ascending: Option<bool>) -> egui::WidgetInfo {
    egui::WidgetInfo {
        current_text_value: sorted_ascending.map(|ascending| {
            if ascending {
                "sorted ascending".to_string()
            } else {
                "sorted descending".to_string()
            }
        }),
        ..egui::WidgetInfo::labeled(egui::accesskit::Role::ColumnHeader, true, label)
    }
}

/// Table with a header, a filter box and a virtualized body.
pub fn data_table<R, F>(
    ui: &mut Ui,
    id: &str,
    columns: &[Column],
    rows: &[R],
    state: &mut TableState,
    row_height: f32,
    mut render: F,
) where
    F: FnMut(&R, &mut Ui),
{
    ui.horizontal(|ui| {
        ui.add(
            egui::TextEdit::singleline(&mut state.filter)
                .desired_width(240.0)
                .hint_text("Filter...")
                .font(egui::TextStyle::Monospace),
        );
        if !state.filter.is_empty() && ui.small_button("Clear").clicked() {
            state.filter.clear();
        }
        ui.label(
            RichText::new(format!("{} rows", rows.len()))
                .size(12.0)
                .color(theme::ink_faint()),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            column_chooser(ui, columns, state);
        });
    });
    ui.add_space(theme::SPACE_XS);
    let body_height = (ui.available_height() - 4.0).max(60.0);
    table_body(
        ui,
        id,
        columns,
        rows,
        state,
        row_height,
        body_height,
        &mut render,
    );
}

/// Draw only the header + virtualized body (no filter box). Callers that own
/// their filter UI use this.
// The argument list is the egui surface being drawn on; bundling it would
// only move the noise to the call sites.
#[expect(
    clippy::too_many_arguments,
    reason = "the parameters are one call's inputs; a struct would only move the list to the call sites"
)]
/// Returns true when the empty-state action button (`TableState::empty_action`)
/// was clicked; most callers ignore it.
pub fn table_body<R, F>(
    ui: &mut Ui,
    id: &str,
    columns: &[Column],
    rows: &[R],
    state: &mut TableState,
    row_height: f32,
    body_height: f32,
    render: &mut F,
) -> bool
where
    F: FnMut(&R, &mut Ui),
{
    table_body_with_empty(
        ui,
        id,
        columns,
        rows,
        state,
        row_height,
        body_height,
        render,
        &mut |ui| {
            ui.add_space(8.0);
            ui.label(
                RichText::new("no matching entries")
                    .size(12.0)
                    .color(theme::ink_faint()),
            );
        },
    )
}

/// Draw a table body with a caller-provided empty state.
#[expect(
    clippy::too_many_arguments,
    reason = "the parameters are one call's inputs; a struct would only move the list to the call sites"
)]
pub fn table_body_with_empty<R, F, E>(
    ui: &mut Ui,
    id: &str,
    columns: &[Column],
    rows: &[R],
    state: &mut TableState,
    row_height: f32,
    body_height: f32,
    render: &mut F,
    empty: &mut E,
) -> bool
where
    F: FnMut(&R, &mut Ui),
    E: FnMut(&mut Ui),
{
    // Keyboard focus (#1683): a press on this body, in this layer, gives the
    // table the navigation keys; a press anywhere else takes them away.
    let body = egui::Rect::from_min_size(
        ui.available_rect_before_wrap().min,
        egui::vec2(ui.available_width(), body_height),
    );
    if let Some(p) = ui.input(|i| {
        i.pointer
            .any_pressed()
            .then(|| i.pointer.interact_pos())
            .flatten()
    }) {
        state.has_keys = body.contains(p) && ui.ctx().layer_id_at(p) == Some(ui.layer_id());
    }
    state.page_rows = ((body_height / row_height.max(1.0)).floor() as usize).saturating_sub(1);
    // Burp's tables scroll sideways when the columns are wider than the
    // view; the scroll area also stops a wide header from widening the parent.
    let view_w = ui.available_width();
    let total: f32 = state
        .visible_indices(columns)
        .iter()
        .map(|&i| state.width_of(columns, i) + DIVIDER)
        .sum();
    let content_w = total.max(view_w - 14.0);
    let outer_h = body_height.min(ui.available_height()) + row_height + 8.0;
    let mut empty_action_clicked = false;
    // Every widget id inside the table is scoped by the table id, so two
    // tables in one parent (Comparer's item lists) never collide.
    ui.push_id(("table_scope", id), |ui| {
        // egui fades the edges of a scrolled area. On rows this low that greys
        // out a whole one, which reads as disabled; the scroll bars already
        // say there is more.
        ui.spacing_mut().scroll.fade.strength = 0.0;
        let mut scroll_area = egui::ScrollArea::horizontal()
            .id_salt(("hscroll", id))
            .max_height(outer_h)
            .auto_shrink([false, true]);
        if rows.is_empty() {
            // A recovery action rendered in an empty table must remain visible
            // even if the populated table was previously scrolled to the right.
            scroll_area = scroll_area.horizontal_scroll_offset(0.0);
        }
        scroll_area.show(ui, |ui| {
            ui.set_width(content_w);
            // Header above body even when the caller's layout is horizontal.
            ui.vertical(|ui| {
                empty_action_clicked = table_body_inner(
                    ui,
                    id,
                    columns,
                    rows,
                    state,
                    row_height,
                    body_height,
                    render,
                    empty,
                );
            });
        });
    });
    empty_action_clicked
}

#[expect(
    clippy::too_many_arguments,
    reason = "the parameters are one call's inputs; a struct would only move the list to the call sites"
)]
fn table_body_inner<R, F, E>(
    ui: &mut Ui,
    id: &str,
    columns: &[Column],
    rows: &[R],
    state: &mut TableState,
    row_height: f32,
    body_height: f32,
    render: &mut F,
    empty: &mut E,
) -> bool
where
    F: FnMut(&R, &mut Ui),
    E: FnMut(&mut Ui),
{
    // Header (Burp's JTable header): left-aligned labels, the sort arrow only on
    // the sorted column, 1px dividers you can drag, and a right-click menu that
    // switches columns on and off.
    let visible = state.visible_indices(columns);
    // The header cells' responses, for the column chooser's right-click menu.
    // The menu hangs on each cell (and the strip after the last one), not on
    // the whole header frame: a click response registered over the frame
    // after its cells would win the pointer and no header would ever sort.
    let mut header_cells: Vec<egui::Response> = Vec::new();
    // The user's table look (Settings > Appearance).
    let look = crate::ui_prefs::with(|p| p.tables.clone());
    egui::Frame::NONE.fill(theme::header_bg()).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 0.0;
            for i in visible {
                let col = &columns[i];
                let width = state.width_of(columns, i);
                let label = if state.sortable && state.sort_col == i {
                    let arrow = if state.sort_asc {
                        " \u{2191}"
                    } else {
                        " \u{2193}"
                    };
                    format!("{}{arrow}", col.label)
                } else {
                    col.label.to_string()
                };
                let (rect, resp) =
                    ui.allocate_exact_size(egui::vec2(width, row_height), egui::Sense::click());
                header_cells.push(resp.clone());
                // The arrow is painted; assistive technology gets the same
                // fact as the header's value, with the label unchanged so
                // automation can still find the header by name (#385).
                let sorted = (state.sortable && state.sort_col == i).then_some(state.sort_asc);
                resp.widget_info(|| header_info(&col.label, sorted));
                if resp.hovered() {
                    ui.painter().rect_filled(rect, 0.0, theme::line());
                }
                ui.painter().with_clip_rect(rect).text(
                    egui::pos2(rect.left() + 5.0, rect.center().y),
                    egui::Align2::LEFT_CENTER,
                    label,
                    egui::FontId::proportional(look.header_font_size),
                    theme::ink(),
                );
                if resp.clicked() && state.sortable {
                    if state.sort_col == i {
                        state.sort_asc = !state.sort_asc;
                    } else {
                        state.sort_col = i;
                        state.sort_asc = true;
                    }
                }
                // Divider: drag to resize.
                let (rect, _) =
                    ui.allocate_exact_size(egui::vec2(DIVIDER, row_height), egui::Sense::hover());
                let drag = ui.interact(
                    resize_rect(rect),
                    ui.scope_id().with(("resize", i)),
                    egui::Sense::drag(),
                );
                if drag.hovered() || drag.dragged() {
                    ui.ctx().set_cursor_icon(egui::CursorIcon::ResizeColumn);
                }
                if drag.dragged() {
                    let new_width = (width + drag.drag_delta().x).max(28.0);
                    if state.widths.len() < columns.len() {
                        state.widths.resize(columns.len(), 0.0);
                    }
                    for (j, slot) in state.widths.iter_mut().enumerate() {
                        if *slot == 0.0 {
                            *slot = columns[j].width;
                        }
                    }
                    state.widths[i] = new_width;
                }
                let active = drag.dragged() || drag.hovered();
                if active || look.column_dividers {
                    ui.painter().rect_filled(
                        egui::Rect::from_min_size(
                            egui::pos2(rect.center().x, rect.top() + 2.0),
                            egui::vec2(1.0, (row_height - 4.0).max(1.0)),
                        ),
                        egui::CornerRadius::ZERO,
                        if active {
                            theme::accent()
                        } else {
                            theme::line_strong()
                        },
                    );
                }
            }
            // The empty strip after the last column: a right-click there
            // opens the chooser too, as on the rest of the header.
            let rest = ui.available_width();
            if rest > 0.0 {
                let (_, resp) =
                    ui.allocate_exact_size(egui::vec2(rest, row_height), egui::Sense::click());
                header_cells.push(resp);
            }
        });
    });
    for cell in &header_cells {
        egui::Popup::context_menu(cell)
            .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
            .show(|ui| {
                for (i, col) in columns.iter().enumerate() {
                    let mut on = state.is_visible(i);
                    if ui.checkbox(&mut on, &col.label).changed() {
                        if state.hidden.len() < columns.len() {
                            state.hidden.resize(columns.len(), true);
                        }
                        state.hidden[i] = on;
                    }
                }
            });
    }

    // `body_height` is what the caller could spare (it may have reserved room for
    // an action row); the pane's own remainder is the other bound.
    let mut empty_action_clicked = false;
    let mut height = body_height.min(ui.available_height());
    // Rows that do not all fit get a pane of whole rows: a part of one at the
    // lower edge reads as a row the horizontal scroll bar has cut (#1704).
    // `reveal_row` and the page keys then land on whole rows too.
    if height >= row_height && row_height * rows.len() as f32 > height {
        height = (height / row_height).floor() * row_height;
    }
    // Virtualized with a manual window: `show_rows` positions the content in
    // layout space, which on this egui build put the rows outside the clip rect
    // (the header drew, the body did not). Windowing off the viewport is explicit
    // and keeps 10k-row tables at a fixed per-frame cost.
    egui::ScrollArea::vertical()
        .id_salt(("table", id))
        .auto_shrink([false, false])
        // An empty table has nothing to scroll: an always-visible bar would
        // draw a full-height thumb (Burp shows none).
        // A bar only when the rows do not fit: one that always shows draws
        // a full-height thumb over a short table (Burp shows none).
        .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::VisibleWhenNeeded)
        .max_height(height)
        .show_viewport(ui, |ui, viewport| {
            // Rows sit flush, like a Swing JTable.
            ui.spacing_mut().item_spacing.y = 0.0;
            let stride = row_height;
            ui.set_min_height(stride * rows.len() as f32);
            settle_on_row(ui, viewport, stride, state);
            if rows.is_empty() {
                ui.add_space(8.0);
                // The owner may explain *why* the table is empty and offer
                // the way out (#700); without that, the caller's own empty
                // state stands, and a caller that has neither gets the
                // generic line.
                match (&state.empty_message, &state.empty_action) {
                    (Some(message), _) => {
                        ui.label(
                            RichText::new(message.clone())
                                .size(12.0)
                                .color(theme::ink_faint()),
                        );
                        if let Some(action) = &state.empty_action {
                            ui.add_space(6.0);
                            if ui.button(action.clone()).clicked() {
                                empty_action_clicked = true;
                            }
                        }
                    }
                    (None, Some(action)) => {
                        if ui.button(action.clone()).clicked() {
                            empty_action_clicked = true;
                        }
                    }
                    (None, None) => {
                        empty(ui);
                    }
                }
                return;
            }
            // Virtualization: only the rows that intersect the viewport (plus one
            // row of slack at each end) are laid out. `viewport` is the visible
            // slice in content coordinates, so scrolling changes `first`/`last`
            // without changing the geometry of the content above the window.
            // A selection moved by the keyboard stays in view: scroll just
            // enough to show its row (Burp's JTable does the same).
            if let Some(i) = state.reveal_row.take()
                && i < rows.len()
            {
                let top = ui.max_rect().top() + stride * i as f32;
                let left = ui.max_rect().left();
                ui.scroll_to_rect(
                    egui::Rect::from_min_max(
                        egui::pos2(left, top),
                        egui::pos2(left + 1.0, top + stride),
                    ),
                    None,
                );
            }
            let first = (viewport.top() / stride).floor().max(0.0) as usize;
            let last = (((viewport.bottom() / stride).ceil() as usize) + 1).min(rows.len());
            if first > 0 {
                ui.add_space(stride * first as f32);
            }
            for row in &rows[first..last] {
                let (rect, _) = ui.allocate_exact_size(
                    egui::vec2(ui.available_width(), row_height),
                    egui::Sense::hover(),
                );
                let mut row_ui = ui.new_child(
                    egui::UiBuilder::new()
                        .max_rect(rect)
                        .layout(egui::Layout::left_to_right(egui::Align::Center)),
                );
                row_ui.set_clip_rect(rect.intersect(ui.clip_rect()));
                // Cells sit flush, so each one starts under its header; with
                // egui's item spacing every cell drifted further right.
                row_ui.spacing_mut().item_spacing.x = 0.0;
                render(row, &mut row_ui);
                // Hover wash over the painted row (#699). Decided by pointer
                // position, not by the row response's `hovered()`: the cells
                // `render` just placed occlude the row's own hover sense
                // across the whole row, so that flag is almost always false.
                // The wash is translucent selection colour, so it reads over
                // zebra and highlight rows without hiding the text, and over
                // a selected row it is the same colour — hover never
                // masquerades as selection. Painting only: hit testing
                // (click, context menu, column resize) is unchanged.
                // Only when the table is what the pointer is over: a dialog
                // or menu above it must not light the row behind (#1699).
                // Half-open in y: a pointer on the line between two rows
                // belongs to the lower one only, not to both.
                let pointer_at_row = ui.ctx().pointer_hover_pos().is_some_and(|p| {
                    p.x >= rect.left()
                        && p.x <= rect.right()
                        && p.y >= rect.top()
                        && p.y < rect.bottom()
                        && ui.clip_rect().contains(p)
                        && ui.ctx().layer_id_at(p).is_none_or(|l| l == ui.layer_id())
                });
                if pointer_at_row && look.hover_wash {
                    ui.painter()
                        .rect_filled(rect, egui::CornerRadius::ZERO, row_hover_bg());
                }
            }
            if last < rows.len() {
                ui.add_space(stride * (rows.len() - last) as f32);
            }
        });
    empty_action_clicked
}

/// Bring the body to rest on a whole row (#1704): the wheel and the scroll bar
/// stop anywhere, which left part of a row at both edges. Moves to the nearest
/// row once the scrolling is over, never during it, nor during the scroll
/// `reveal_row` starts (the position is still changing then).
/// A pane that is not whole rows high (lower than one row) has no such place at
/// its end, so it is left alone.
fn settle_on_row(ui: &Ui, viewport: egui::Rect, stride: f32, state: &mut TableState) {
    let past_row = |y: f32| y - (y / stride).round() * stride;
    let top = viewport.top();
    let moving = (top - state.scrolled_to).abs() > 0.01;
    state.scrolled_to = top;
    let off = past_row(top);
    if off.abs() < 0.25 || past_row(viewport.height()).abs() > 0.5 {
        return;
    }
    if moving {
        // Look again: the next frame tells whether this was the last step.
        ui.ctx().request_repaint();
    } else if ui.input(|i| !i.is_scrolling() && !i.pointer.any_down()) {
        ui.scroll_with_delta(egui::vec2(0.0, off));
        // `viewport` is a frame behind the scroll this starts. The next frame
        // must not take that for standing still and aim again from there.
        state.scrolled_to = f32::INFINITY;
    }
}

/// Hover wash for a table row (#699): a deeper step of the selection
/// colour at partial alpha, painted over the row. The selection colour
/// itself is near-white in the light palette, so a wash of it would be
/// invisible; deepening it keeps the hover distinct from the zebra
/// stripe, from a plain row, and from a full (opaque) selection.
fn row_hover_bg() -> egui::Color32 {
    // Painted over the cells, so it stays light enough that the row's text
    // keeps its contrast.
    let c = theme::selection_bg().gamma_multiply(0.72);
    egui::Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), 90)
}

/// The area that starts a column resize: the divider itself. It used to be
/// 2 px wider on each side, which took the last 2 px of the header cell
/// before it and the first 2 px of the next one: a click there resized
/// (or did nothing) instead of sorting (#517 review note).
pub fn resize_rect(divider: egui::Rect) -> egui::Rect {
    divider
}

/// Width of the draggable divider after each header cell; body rows leave the
/// same gap so cells stay under their headers.
pub const DIVIDER: f32 = 3.0;

/// Render one cell of `width` inside a row (elided with an ellipsis). A row of
/// a table is drawn with [`cells`], which keeps to the columns as the user made
/// them; this is for a view that lays its cells out itself.
///
/// The height is passed in rather than read from `available_height()`: inside a
/// row's horizontal layout that value is the leftover of the row, which is zero
/// once a cell has been placed, and a zero-height label paints nothing.
pub fn cell_w(
    ui: &mut Ui,
    col: &Column,
    width: f32,
    text: impl Into<String>,
    color: Option<eframe::egui::Color32>,
    row_height: f32,
) {
    // Not selectable: a selectable label senses clicks and drags itself, so a
    // click on a cell's text never reached the row (only clicks on the empty
    // part of a row selected it). Burp's table cells are not text-selectable.
    // A truncated cell reveals its full value on hover (#699): egui attaches
    // that tooltip only when the laid-out text was really cut, from the
    // label's own layout. Measuring it a second time here doubled the text
    // layout of every visible cell on every frame.
    // The text is still copyable: a right-click notes the cell and its row
    // for `copy_menu` ("Copy cell", "Copy row").
    let text: String = text.into();
    let cell_rect = ui
        .allocate_exact_size(egui::vec2(width, row_height), egui::Sense::hover())
        .0;
    note_cell(ui, cell_rect, &col.label, &text);
    let rich = RichText::new(text)
        .size(crate::ui_prefs::with(|p| p.tables.font_size))
        .color(color.unwrap_or_else(theme::ink_dim));
    let label = egui::Label::new(rich)
        .truncate()
        .show_tooltip_when_elided(true)
        .selectable(false);
    let rect = cell_rect.shrink2(egui::vec2(5.0, 0.0));
    let layout = if col.align_right {
        egui::Layout::right_to_left(egui::Align::Center)
    } else {
        egui::Layout::left_to_right(egui::Align::Center)
    };
    let mut inner = ui.new_child(egui::UiBuilder::new().max_rect(rect).layout(layout));
    inner.add(label);
}

/// The cell and row a right-click landed on, kept for the menu it opens.
#[derive(Clone, Default)]
struct Picked {
    /// The frame of the right-click (a later one starts afresh).
    frame: u64,
    column: String,
    cell: Option<String>,
    row: Option<String>,
}

fn picked_id() -> egui::Id {
    egui::Id::unique("table-picked-cell")
}

/// The secondary button went down on this frame with the pointer in `rect`.
fn secondary_pressed_in(ui: &Ui, rect: egui::Rect) -> bool {
    ui.input(|i| i.pointer.secondary_pressed()) && ui.rect_contains_pointer(rect)
}

fn note(ui: &Ui, set: impl FnOnce(&mut Picked)) {
    let frame = ui.ctx().cumulative_frame_nr();
    ui.data_mut(|d| {
        let picked = d.get_temp_mut_or_default::<Picked>(picked_id());
        if picked.frame != frame {
            *picked = Picked {
                frame,
                ..Default::default()
            };
        }
        set(picked);
    });
}

/// Note `text` as the cell under a right-click, if one just landed in
/// `rect`. `cell_w` does this for every cell it draws; a table that paints
/// its own cells calls it for each of them.
pub fn note_cell(ui: &Ui, rect: egui::Rect, column: &str, text: &str) {
    if secondary_pressed_in(ui, rect) {
        note(ui, |p| {
            p.column = column.to_owned();
            p.cell = Some(text.to_owned());
        });
    }
}

/// Note `row` (its cells, tab separated) as the row under a right-click.
/// The caller has checked that the click is on the row.
pub fn note_row(ui: &Ui, row: String) {
    note(ui, |p| p.row = Some(row));
}

/// `note_row` for a table that paints its own cells: `rect` is the row.
pub fn note_row_in(ui: &Ui, rect: egui::Rect, row: impl FnOnce() -> String) {
    if secondary_pressed_in(ui, rect) {
        note_row(ui, row());
    }
}

/// What "Copy cell" and "Copy row" would copy for the last right-click.
fn picked(ui: &Ui) -> (String, Option<String>, Option<String>) {
    ui.data(|d| d.get_temp::<Picked>(picked_id()))
        .map(|p| (p.column, p.cell, p.row))
        .unwrap_or_default()
}

/// The copy items of a table row's right-click menu: the cell under the
/// pointer and the whole row (tab separated, as a spreadsheet pastes it).
/// Table cells are not text-selectable, so this is how a value is copied.
pub fn copy_menu(ui: &mut Ui) {
    let (column, cell, row) = picked(ui);
    let label = if column.trim().is_empty() {
        "Copy cell".to_owned()
    } else {
        format!("Copy cell ({})", column.trim())
    };
    if ui
        .add_enabled(cell.is_some(), egui::Button::new(label))
        .clicked()
    {
        ui.ctx().copy_text(cell.unwrap_or_default());
        ui.close();
    }
    if ui
        .add_enabled(row.is_some(), egui::Button::new("Copy row"))
        .clicked()
    {
        ui.ctx().copy_text(row.unwrap_or_default());
        ui.close();
    }
}

/// Draw one row of cells, skipping hidden columns. Callers keep their column
/// indices; only the visible ones are rendered.
pub fn cells(
    ui: &mut Ui,
    columns: &[Column],
    state: &TableState,
    row_height: f32,
    cells: &[(usize, String, Option<eframe::egui::Color32>)],
) {
    ui.spacing_mut().item_spacing.x = 0.0;
    if secondary_pressed_in(ui, ui.max_rect()) {
        let row: Vec<&str> = cells
            .iter()
            .filter(|(idx, _, _)| state.is_visible(*idx))
            .map(|(_, text, _)| text.as_str())
            .collect();
        note_row(ui, row.join("\t"));
    }
    for (idx, text, colour) in cells {
        if !state.is_visible(*idx) {
            continue;
        }
        cell_w(
            ui,
            &columns[*idx],
            state.width_of(columns, *idx),
            text.clone(),
            *colour,
            row_height,
        );
        ui.add_space(DIVIDER);
    }
}

/// Where [`cells`] put column `idx` in a row it drew into `row`: `None`
/// when the column is hidden. For what a cell needs beside its text, such
/// as a tooltip of its own.
pub fn cell_rect(
    columns: &[Column],
    state: &TableState,
    row: egui::Rect,
    idx: usize,
) -> Option<egui::Rect> {
    if !state.is_visible(idx) {
        return None;
    }
    let before: f32 = (0..idx)
        .filter(|&i| state.is_visible(i))
        .map(|i| state.width_of(columns, i) + DIVIDER)
        .sum();
    let left = row.left() + before;
    Some(egui::Rect::from_x_y_ranges(
        left..=left + state.width_of(columns, idx),
        row.y_range(),
    ))
}

/// #1709: the tooltip of a TLS column's cell, column `idx` of the row
/// `cells` drew as `row`: the protocol and the cipher suite, `agreed`, as
/// `net::tls_seen` remembers them for the row's server.
pub fn tls_cell_tooltip(
    ui: &Ui,
    columns: &[Column],
    state: &TableState,
    row: &egui::Response,
    idx: usize,
    agreed: &str,
) {
    let Some(cell) = cell_rect(columns, state, row.rect, idx) else {
        return;
    };
    if row.hovered() && ui.rect_contains_pointer(cell) {
        row.clone().on_hover_ui_at_pointer(|ui| {
            ui.label(agreed);
            ui.label(
                RichText::new(
                    "The protocol and cipher suite agreed on the last connection to this \
                     server in this session",
                )
                .size(11.5)
                .color(theme::ink_dim()),
            );
        });
    }
}

/// Leaves the place of a row that is scrolled out of view empty; the caller
/// then draws nothing for it. For lists whose rows are `height` high.
pub fn skip_hidden_row(ui: &mut Ui, height: f32) -> bool {
    let size = egui::vec2(ui.available_width(), height);
    let hidden = !ui.is_rect_visible(egui::Rect::from_min_size(ui.cursor().min, size));
    if hidden {
        ui.allocate_space(size);
    }
    hidden
}

/// A row of cells that a click selects; true when it was clicked.
pub fn select_row(
    ui: &mut Ui,
    columns: &[Column],
    state: &TableState,
    row_height: f32,
    selected: bool,
    row: &[(usize, String, Option<eframe::egui::Color32>)],
) -> bool {
    if selected {
        let size = egui::vec2(ui.available_width(), row_height);
        let rect = egui::Rect::from_min_size(ui.cursor().min, size);
        ui.painter().rect_filled(rect, 0.0, theme::selection_bg());
    }
    let row = ui
        .horizontal(|ui| cells(ui, columns, state, row_height, row))
        .response
        .interact(egui::Sense::click());
    row.context_menu(copy_menu);
    row.clicked()
}

/// A key that moves a table's selection (Burp's JTable keys).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NavKey {
    Up,
    Down,
    PageUp,
    PageDown,
    Home,
    End,
}

/// The row a navigation key selects in a table of `len` rows, given the
/// selected row's position. With nothing selected, Down and Page Down start
/// at the top and Up and Page Up at the bottom.
pub fn nav_target(len: usize, pos: Option<usize>, key: NavKey, page: usize) -> Option<usize> {
    if len == 0 {
        return None;
    }
    let last = len - 1;
    Some(match (key, pos) {
        (NavKey::Home, _) => 0,
        (NavKey::End, _) => last,
        (NavKey::Down | NavKey::PageDown, None) => 0,
        (NavKey::Up | NavKey::PageUp, None) => last,
        (NavKey::Down, Some(p)) => (p + 1).min(last),
        (NavKey::Up, Some(p)) => p.saturating_sub(1),
        (NavKey::PageDown, Some(p)) => (p + page.max(1)).min(last),
        (NavKey::PageUp, Some(p)) => p.saturating_sub(page.max(1)),
    })
}

/// The navigation key pressed this frame, when no text field has the
/// keyboard (a filter box keeps its own Up/Down/Home/End) and no menu or
/// popup is open. Shift is allowed (it extends a multi-row selection).
pub fn nav_key(ctx: &egui::Context) -> Option<NavKey> {
    if ctx.egui_wants_keyboard_input() || egui::Popup::is_any_open(ctx) {
        return None;
    }
    ctx.input(|i| {
        let m = i.modifiers;
        if m.ctrl || m.alt || m.command {
            return None;
        }
        [
            (egui::Key::ArrowUp, NavKey::Up),
            (egui::Key::ArrowDown, NavKey::Down),
            (egui::Key::PageUp, NavKey::PageUp),
            (egui::Key::PageDown, NavKey::PageDown),
            (egui::Key::Home, NavKey::Home),
            (egui::Key::End, NavKey::End),
        ]
        .into_iter()
        .find(|(k, _)| i.key_pressed(*k))
        .map(|(_, n)| n)
    })
}

/// Keyboard selection for a table that has the keyboard
/// ([`TableState::has_keys`]): moves `sel` by the key pressed this frame and
/// asks the table to scroll the new row into view. `id_of` gives each row's
/// id; Page Up/Down move by the rows visible (`page` until the table has
/// been drawn once). Returns true when the selection moved.
pub fn keyboard_select<R, K: PartialEq + Clone>(
    ctx: &egui::Context,
    rows: &[R],
    sel: &mut Option<K>,
    state: &mut TableState,
    page: usize,
    id_of: impl Fn(&R) -> K,
) -> bool {
    if !state.has_keys {
        return false;
    }
    let Some(key) = nav_key(ctx) else {
        return false;
    };
    let page = if state.page_rows > 0 {
        state.page_rows
    } else {
        page
    };
    let pos = sel
        .as_ref()
        .and_then(|s| rows.iter().position(|r| id_of(r) == *s));
    let Some(i) = nav_target(rows.len(), pos, key, page) else {
        return false;
    };
    if pos == Some(i) {
        return false;
    }
    *sel = Some(id_of(&rows[i]));
    state.reveal_row = Some(i);
    ctx.request_repaint();
    true
}

/// Multi-row selection of a table, as in Burp's JTables: a click selects one
/// row, Ctrl+click toggles a row, Shift+click selects the range from the last
/// plain or Ctrl click (the anchor). `order` is the visible row order.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct MultiSelect {
    pub ids: std::collections::BTreeSet<u64>,
    pub anchor: Option<u64>,
}

impl MultiSelect {
    pub fn click(&mut self, order: &[u64], clicked: u64, ctrl: bool, shift: bool) {
        match (
            shift,
            self.anchor
                .and_then(|a| order.iter().position(|id| *id == a)),
            order.iter().position(|id| *id == clicked),
        ) {
            (true, Some(a), Some(c)) => {
                if !ctrl {
                    self.ids.clear();
                }
                let (lo, hi) = if a <= c { (a, c) } else { (c, a) };
                self.ids.extend(order[lo..=hi].iter().copied());
            }
            _ if ctrl => {
                if !self.ids.remove(&clicked) {
                    self.ids.insert(clicked);
                }
                self.anchor = Some(clicked);
            }
            _ => {
                self.ids.clear();
                self.ids.insert(clicked);
                self.anchor = Some(clicked);
            }
        }
    }

    /// The row a table shows after [`Self::click`] on `clicked`: that one, or,
    /// when the click took it out of the selection, the nearest one left.
    pub fn after_click(&self, order: &[u64], clicked: u64) -> Option<u64> {
        if self.ids.contains(&clicked) {
            return Some(clicked);
        }
        let at = order.iter().position(|id| *id == clicked)?;
        (order.iter().enumerate())
            .filter(|(_, id)| self.ids.contains(id))
            .min_by_key(|(i, _)| i.abs_diff(at))
            .map(|(_, id)| *id)
    }

    /// Select every visible row (Ctrl+A).
    pub fn select_all(&mut self, order: &[u64]) {
        self.ids = order.iter().copied().collect();
        self.anchor = order.first().copied();
    }

    /// Drop ids that are no longer visible.
    pub fn retain_visible(&mut self, order: &[u64]) {
        if self.ids.is_empty() && self.anchor.is_none() {
            return;
        }
        let visible: std::collections::BTreeSet<u64> = order.iter().copied().collect();
        self.ids.retain(|id| visible.contains(id));
        if self.anchor.is_some_and(|a| !visible.contains(&a)) {
            self.anchor = None;
        }
    }

    /// The rows a context-menu command acts on: the whole selection when the
    /// clicked row is part of it, otherwise just that row (Burp's rule).
    pub fn targets(&self, order: &[u64], clicked: u64) -> Vec<u64> {
        if self.ids.len() > 1 && self.ids.contains(&clicked) {
            order
                .iter()
                .copied()
                .filter(|id| self.ids.contains(id))
                .collect()
        } else {
            vec![clicked]
        }
    }
}

#[cfg(test)]
mod tests {
    /// #1709: a cell's place follows the widths and the hidden columns
    /// before it.
    #[test]
    fn a_cells_rectangle_follows_the_visible_columns_before_it() {
        use super::{Column, DIVIDER, TableState, cell_rect};
        let columns = [
            Column::new("#", 50.0),
            Column::new("Host", 200.0),
            Column::new("TLS", 56.0),
        ];
        let row = egui::Rect::from_min_size(egui::pos2(10.0, 40.0), egui::vec2(900.0, 19.0));
        let mut state = TableState::default();
        let cell = cell_rect(&columns, &state, row, 2).unwrap();
        assert_eq!(cell.left(), 10.0 + 50.0 + DIVIDER + 200.0 + DIVIDER);
        assert_eq!((cell.width(), cell.y_range()), (56.0, row.y_range()));
        // The user made "#" wider and hid "Host".
        state.widths = vec![80.0];
        state.hidden = vec![true, false, true];
        let cell = cell_rect(&columns, &state, row, 2).unwrap();
        assert_eq!(cell.left(), 10.0 + 80.0 + DIVIDER);
        assert_eq!(cell_rect(&columns, &state, row, 1), None, "hidden");
    }

    #[test]
    fn navigation_keys_move_the_selection_and_stop_at_the_ends() {
        use super::{NavKey::*, nav_target};
        assert_eq!(nav_target(0, None, Down, 20), None);
        assert_eq!(nav_target(5, None, Down, 20), Some(0));
        assert_eq!(nav_target(5, None, Up, 20), Some(4));
        assert_eq!(nav_target(5, Some(4), Down, 20), Some(4));
        assert_eq!(nav_target(5, Some(0), Up, 20), Some(0));
        assert_eq!(nav_target(50, Some(10), PageDown, 20), Some(30));
        assert_eq!(nav_target(50, Some(40), PageDown, 20), Some(49));
        assert_eq!(nav_target(50, Some(10), PageUp, 20), Some(0));
        assert_eq!(nav_target(50, Some(10), Home, 20), Some(0));
        assert_eq!(nav_target(50, None, End, 20), Some(49));
        assert_eq!(
            nav_target(50, Some(10), PageDown, 0),
            Some(11),
            "a page is at least one row"
        );
    }

    /// #517: the resize area stays inside the divider, so a header click
    /// next to it still sorts.
    #[test]
    fn the_resize_area_is_the_divider_only() {
        let divider = egui::Rect::from_min_size(egui::pos2(100.0, 0.0), egui::vec2(DIVIDER, 19.0));
        let area = resize_rect(divider);
        assert_eq!(area, divider);
        // The two pixels either side belong to the header cells.
        assert!(!area.contains(egui::pos2(99.0, 5.0)));
        assert!(!area.contains(egui::pos2(100.0 + DIVIDER + 1.0, 5.0)));
        assert!(area.contains(egui::pos2(101.0, 5.0)));
    }

    use super::*;

    /// #385: the sorted column's header carries its direction for assistive
    /// technology, the others carry only their label.
    #[test]
    fn the_sorted_header_exposes_its_direction_to_accessibility() {
        let ctx = egui::Context::default();
        ctx.enable_accesskit();
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(800.0, 600.0));
        let cols = [
            Column::new("Status code", 120.0),
            Column::new("Host", 200.0),
        ];
        let rows: Vec<usize> = (0..3).collect();
        let headers = |sort_col: usize, asc: bool| -> Vec<(String, Option<String>)> {
            let mut found = Vec::new();
            let mut st = TableState::sorted();
            st.sort_col = sort_col;
            st.sort_asc = asc;
            for _ in 0..2 {
                let out = ctx.run_ui(
                    egui::RawInput {
                        screen_rect: Some(screen),
                        ..Default::default()
                    },
                    |ui| {
                        egui::CentralPanel::default().show(ui, |ui| {
                            table_body(ui, "t", &cols, &rows, &mut st, 19.0, 300.0, &mut |_, _| {});
                        });
                    },
                );
                found.clear();
                if let Some(update) = &out.platform_output.accesskit_update {
                    for (_, node) in &update.nodes {
                        if node.role() == egui::accesskit::Role::ColumnHeader {
                            found.push((
                                node.label().unwrap_or_default().to_string(),
                                node.value().map(str::to_string),
                            ));
                        }
                    }
                }
                out.drop_without_applying_deltas();
            }
            found.sort();
            found
        };
        assert_eq!(
            headers(0, true),
            [
                ("Host".to_string(), None),
                (
                    "Status code".to_string(),
                    Some("sorted ascending".to_string())
                ),
            ]
        );
        assert_eq!(
            headers(1, false),
            [
                ("Host".to_string(), Some("sorted descending".to_string())),
                ("Status code".to_string(), None),
            ]
        );
    }

    /// D-02: a click on a column header sorts by that column and a second click
    /// reverses it, whether press and release arrive in separate frames (a
    /// person) or in one (automation over egui-mcp). A right-click opens the
    /// column chooser and does not sort.
    #[test]
    fn clicking_a_header_sorts_by_that_column() {
        let ctx = egui::Context::default();
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(800.0, 600.0));
        let cols = [Column::new("Status", 120.0), Column::new("Host", 200.0)];
        let rows: Vec<usize> = (0..3).collect();
        let mut st = TableState::sorted();
        let run = |st: &mut TableState, events: Vec<egui::Event>| {
            ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(screen),
                    events,
                    ..Default::default()
                },
                |ui| {
                    egui::CentralPanel::default().show(ui, |ui| {
                        table_body(ui, "t", &cols, &rows, st, 19.0, 300.0, &mut |_, _| {});
                    });
                },
            )
            .drop_without_applying_deltas();
        };
        // The "Host" header: second column, inside the 19 px header row.
        let host = egui::pos2(8.0 + 120.0 + 40.0, 8.0 + 9.0);
        let button = |pos, button, pressed| egui::Event::PointerButton {
            pos,
            button,
            pressed,
            modifiers: Default::default(),
        };
        let primary = egui::PointerButton::Primary;
        run(&mut st, vec![]);
        run(&mut st, vec![egui::Event::PointerMoved(host)]);
        run(&mut st, vec![button(host, primary, true)]);
        run(&mut st, vec![button(host, primary, false)]);
        assert_eq!((st.sort_col, st.sort_asc), (1, true), "first click");
        // A one-frame click (move, press and release together) reverses it.
        run(&mut st, vec![]);
        run(
            &mut st,
            vec![
                egui::Event::PointerMoved(host),
                button(host, primary, true),
                button(host, primary, false),
            ],
        );
        run(&mut st, vec![]);
        assert_eq!((st.sort_col, st.sort_asc), (1, false), "second click");
        // A right-click sorts nothing.
        let secondary = egui::PointerButton::Secondary;
        run(&mut st, vec![button(host, secondary, true)]);
        run(&mut st, vec![button(host, secondary, false)]);
        assert_eq!((st.sort_col, st.sort_asc), (1, false), "right-click");
        // ...and opens the column chooser instead.
        run(&mut st, vec![]);
        assert!(egui::Popup::is_any_open(&ctx), "the column chooser opened");
    }

    /// Clicks on table rows, with press and release in separate frames (a
    /// person) and in one frame (automation over egui-mcp).
    #[test]
    fn rows_receive_clicks() {
        let ctx = egui::Context::default();
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(800.0, 600.0));
        let cols = [Column::new("#", 60.0), Column::new("Data", 300.0)];
        let rows: Vec<usize> = (0..5).collect();
        let run = |events: Vec<egui::Event>| -> Option<usize> {
            let mut hit = None;
            let mut st = TableState::new();
            ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(screen),
                    events,
                    ..Default::default()
                },
                |ui| {
                    egui::CentralPanel::default().show(ui, |ui| {
                        table_body(ui, "t", &cols, &rows, &mut st, 19.0, 300.0, &mut |i, ui| {
                            let rr = egui::Rect::from_min_size(
                                ui.cursor().min,
                                egui::vec2(ui.available_width(), 19.0),
                            );
                            let r = ui.interact(
                                rr,
                                egui::Id::unique(("row", *i)),
                                egui::Sense::click(),
                            );
                            // A long cell under the pointer, as in a real table.
                            cell_w(
                                ui,
                                &Column::new("Data", 300.0),
                                300.0,
                                format!("row {i} with a long text cell under the pointer"),
                                None,
                                19.0,
                            );
                            if r.clicked() {
                                hit = Some(*i);
                            }
                        });
                    });
                },
            )
            .drop_without_applying_deltas();
            hit
        };
        // Row 2 sits under the header: header ~19 px, rows of 19 px.
        let at = egui::pos2(100.0, 8.0 + 19.0 + 19.0 * 2.0 + 9.0 + 8.0);
        let press = |pressed| egui::Event::PointerButton {
            pos: at,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Default::default(),
        };
        run(vec![]);
        run(vec![egui::Event::PointerMoved(at)]);
        let mut got = run(vec![press(true)]);
        got = got.or(run(vec![press(false)]));
        let slow = got;
        run(vec![]);
        let fast = run(vec![
            egui::Event::PointerMoved(at),
            press(true),
            press(false),
        ])
        .or(run(vec![]));
        assert!(
            slow.is_some() && fast.is_some(),
            "slow click -> {slow:?}, one-frame click -> {fast:?}"
        );
        assert_eq!(slow, fast);
    }

    #[test]
    fn dragging_a_column_divider_resizes_the_column() {
        let ctx = egui::Context::default();
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(800.0, 600.0));
        let cols = [Column::new("Host", 120.0), Column::new("Path", 200.0)];
        let rows: Vec<usize> = Vec::new();
        let mut state = TableState::new();
        let run = |state: &mut TableState, events: Vec<egui::Event>| {
            ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(screen),
                    events,
                    ..Default::default()
                },
                |ui| {
                    egui::CentralPanel::default().show(ui, |ui| {
                        table_body(ui, "t", &cols, &rows, state, 19.0, 300.0, &mut |_, _| {});
                    });
                },
            )
            .drop_without_applying_deltas();
        };
        let start = egui::pos2(8.0 + 120.5, 8.0 + 9.0);
        let end = start + egui::vec2(34.0, 0.0);
        let button = |pos, pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Default::default(),
        };

        run(&mut state, vec![]);
        run(&mut state, vec![egui::Event::PointerMoved(start)]);
        run(&mut state, vec![button(start, true)]);
        run(&mut state, vec![egui::Event::PointerMoved(end)]);
        run(&mut state, vec![button(end, false)]);

        assert_eq!(state.width_of(&cols, 0), 154.0);
    }

    #[test]
    fn row_context_menu_opens_over_a_long_cell() {
        let ctx = egui::Context::default();
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(800.0, 600.0));
        let cols = [Column::new("Data", 300.0)];
        let rows = ["a long cell value that is truncated in a narrow column"];
        let mut state = TableState::new();
        let run = |state: &mut TableState, events: Vec<egui::Event>| {
            ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(screen),
                    events,
                    ..Default::default()
                },
                |ui| {
                    egui::CentralPanel::default().show(ui, |ui| {
                        table_body(
                            ui,
                            "t",
                            &cols,
                            &rows,
                            state,
                            19.0,
                            300.0,
                            &mut |value, ui| {
                                let rect = egui::Rect::from_min_size(
                                    ui.cursor().min,
                                    egui::vec2(ui.available_width(), 19.0),
                                );
                                let row = ui.interact(
                                    rect,
                                    egui::Id::unique("history-row"),
                                    egui::Sense::click(),
                                );
                                cell_w(ui, &cols[0], cols[0].width, *value, None, 19.0);
                                row.context_menu(|ui| {
                                    ui.label("row context action");
                                });
                            },
                        );
                    });
                },
            )
            .drop_without_applying_deltas();
        };
        let at = egui::pos2(100.0, 8.0 + 19.0 + 9.0 + 8.0);
        let button = |pressed| egui::Event::PointerButton {
            pos: at,
            button: egui::PointerButton::Secondary,
            pressed,
            modifiers: Default::default(),
        };

        run(&mut state, vec![]);
        run(&mut state, vec![egui::Event::PointerMoved(at)]);
        run(&mut state, vec![button(true)]);
        run(&mut state, vec![button(false)]);
        run(&mut state, vec![]);

        assert!(
            egui::Popup::is_any_open(&ctx),
            "the row context menu should open"
        );
    }

    #[test]
    fn multi_select_follows_click_ctrl_and_shift() {
        let order = [10, 11, 12, 13, 14];
        let mut s = MultiSelect::default();
        s.click(&order, 11, false, false);
        assert_eq!(s.ids.iter().copied().collect::<Vec<_>>(), [11]);
        s.click(&order, 13, false, true); // shift: range from the anchor
        assert_eq!(s.ids.iter().copied().collect::<Vec<_>>(), [11, 12, 13]);
        s.click(&order, 10, false, true); // shift again: the range moves, anchor stays
        assert_eq!(s.ids.iter().copied().collect::<Vec<_>>(), [10, 11]);
        s.click(&order, 14, true, false); // ctrl adds and moves the anchor
        assert_eq!(s.ids.iter().copied().collect::<Vec<_>>(), [10, 11, 14]);
        s.click(&order, 11, true, false); // ctrl again removes
        assert_eq!(s.ids.iter().copied().collect::<Vec<_>>(), [10, 14]);
        s.click(&order, 12, true, true); // ctrl+shift extends without clearing
        assert_eq!(s.ids.iter().copied().collect::<Vec<_>>(), [10, 11, 12, 14]);
        // The row that is shown is one that is selected.
        assert_eq!(s.after_click(&order, 12), Some(12));
        assert_eq!(s.after_click(&order, 13), Some(12));
        assert_eq!(MultiSelect::default().after_click(&order, 13), None);
        // Commands act on the selection only when the clicked row is in it.
        assert_eq!(s.targets(&order, 12), [10, 11, 12, 14]);
        assert_eq!(s.targets(&order, 13), [13]);
        s.retain_visible(&[10, 12]);
        assert_eq!(s.ids.iter().copied().collect::<Vec<_>>(), [10, 12]);
        s.select_all(&order);
        assert_eq!(s.ids.len(), 5);
        s.click(&order, 12, false, false);
        assert_eq!(s.targets(&order, 12), [12]);
    }

    fn rows() -> Vec<(u64, String, String)> {
        vec![
            (3, "GET".into(), "/c".into()),
            (1, "POST".into(), "/a".into()),
            (2, "GET".into(), "/b".into()),
        ]
    }

    #[test]
    fn sort_rows_by_column_asc_and_desc() {
        let mut data = rows();
        let mut state = TableState::new();
        state.sort_col = 0;
        state.sort_asc = true;
        sort_rows(&mut data, &state, |r, _| format!("{:020}", r.0));
        assert_eq!(data.iter().map(|r| r.0).collect::<Vec<_>>(), vec![1, 2, 3]);
        state.sort_asc = false;
        sort_rows(&mut data, &state, |r, _| format!("{:020}", r.0));
        assert_eq!(data.iter().map(|r| r.0).collect::<Vec<_>>(), vec![3, 2, 1]);
    }

    #[test]
    fn sort_rows_by_method_then_path() {
        let mut data = rows();
        let mut state = TableState::new();
        state.sort_col = 1;
        state.sort_asc = true;
        sort_rows(&mut data, &state, |r, _| r.1.clone());
        assert_eq!(data[0].1, "GET");
        assert_eq!(data[2].1, "POST");
    }

    /// AR-07: merging new rows into a sorted table gives exactly what
    /// sorting everything gives, ties included, in both directions.
    #[test]
    fn merging_new_rows_equals_sorting_all_of_them() {
        // (key, arrival number); a small key range forces ties.
        let row = |n: u32| ((n.wrapping_mul(2654435761) >> 7) % 9, n);
        let key = |r: &(u32, u32), _: usize| format!("{:03}", r.0);
        for asc in [true, false] {
            let mut st = TableState::sorted();
            st.sort_col = 0;
            st.sort_asc = asc;
            // The table as built so far: newest first, then sorted.
            let mut table: Vec<(u32, u32)> = (0..200).rev().map(row).collect();
            sort_rows(&mut table, &st, key);
            let mut seen = 200;
            for batch in [1u32, 3, 1, 17, 2] {
                let fresh: Vec<(u32, u32)> = (seen..seen + batch).rev().map(row).collect();
                seen += batch;
                table = merge_sorted_rows(table, fresh, &st, key);
                let mut all: Vec<(u32, u32)> = (0..seen).rev().map(row).collect();
                sort_rows(&mut all, &st, key);
                assert_eq!(table, all, "asc={asc} after {seen} rows");
            }
        }
        // Unsorted: new rows go on top.
        let merged = merge_sorted_rows(vec![2, 1], vec![4, 3], &TableState::sorted(), |r, _| {
            r.to_string()
        });
        assert_eq!(merged, [4, 3, 2, 1]);
    }

    #[test]
    fn unsorted_state_keeps_input_order() {
        let mut data = rows();
        let state = TableState::new();
        sort_rows(&mut data, &state, |r, _| r.2.clone());
        assert_eq!(data.iter().map(|r| r.0).collect::<Vec<_>>(), vec![3, 1, 2]);
    }

    #[test]
    fn filter_rows_is_case_insensitive() {
        let data = rows();
        let mut state = TableState::new();
        state.filter = "get".into();
        let filtered = filter_rows(&data, &state, |r| format!("{} {}", r.1, r.2));
        assert_eq!(filtered.len(), 2);
        assert!(filtered.iter().all(|r| r.1 == "GET"));
        state.filter = "  /a ".into();
        let filtered = filter_rows(&data, &state, |r| format!("{} {}", r.1, r.2));
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].0, 1);
    }

    fn painted_cell_text_after_hover(text: &str, width: f32) -> (Vec<String>, Vec<String>) {
        let ctx = egui::Context::default();
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(800.0, 600.0));
        let column = Column::new("Value", width);
        let mut first_hover = Vec::new();
        let mut painted = Vec::new();
        let mut pointer_over_cell = false;
        for (time, events) in [
            (0.0, Vec::new()),
            (0.1, vec![egui::Event::PointerMoved(egui::pos2(24.0, 17.0))]),
            (1.0, Vec::new()),
            (2.0, Vec::new()),
        ] {
            let out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(screen),
                    time: Some(time),
                    events,
                    ..Default::default()
                },
                |ui| {
                    egui::CentralPanel::default().show(ui, |ui| {
                        if time == 2.0 {
                            let rect =
                                egui::Rect::from_min_size(ui.cursor().min, egui::vec2(width, 19.0));
                            pointer_over_cell = ui.rect_contains_pointer(rect);
                        }
                        cell_w(ui, &column, width, text, None, 19.0);
                    });
                },
            );
            let texts: Vec<_> = out
                .shapes
                .iter()
                .filter_map(|clipped| {
                    if let egui::Shape::Text(text) = &clipped.shape {
                        Some(text.galley.job.text.clone())
                    } else {
                        None
                    }
                })
                .collect();
            if time == 0.1 {
                first_hover = texts.clone();
            }
            painted = texts;
            out.drop_without_applying_deltas();
        }
        assert!(
            pointer_over_cell,
            "the simulated pointer should remain over the cell"
        );
        (first_hover, painted)
    }

    #[test]
    fn truncated_table_cells_reveal_the_full_value_after_hover() {
        let full = "https://api.example.test/v1/users?cursor=abcdef";
        let (first_hover, settled) = painted_cell_text_after_hover(full, 64.0);

        assert_eq!(
            first_hover
                .iter()
                .filter(|text| text.as_str() == full)
                .count(),
            1,
            "the tooltip should wait for egui's hover delay"
        );
        assert_eq!(
            settled.iter().filter(|text| text.as_str() == full).count(),
            2,
            "the single tooltip should show the full value after the delay, got {settled:?}"
        );
    }

    #[test]
    fn complete_table_cells_do_not_show_redundant_tooltips() {
        let (_, painted) = painted_cell_text_after_hover("GET", 64.0);

        assert_eq!(
            painted.iter().filter(|text| text.as_str() == "GET").count(),
            1
        );
    }

    #[test]
    fn empty_table_uses_the_callers_contextual_empty_state() {
        let ctx = egui::Context::default();
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(800.0, 600.0));
        let columns = [Column::new("Host", 100.0)];
        let rows: [usize; 0] = [];
        let mut state = TableState::default();
        let mut painted_text = Vec::new();

        let out = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            },
            |ui| {
                egui::CentralPanel::default().show(ui, |ui| {
                    table_body_with_empty(
                        ui,
                        "empty",
                        &columns,
                        &rows,
                        &mut state,
                        19.0,
                        300.0,
                        &mut |_, _| {},
                        &mut |ui| {
                            ui.label("No HTTP traffic yet");
                            let _ = ui.button("Open browser");
                        },
                    );
                });
            },
        );
        painted_text.extend(out.shapes.iter().filter_map(|clipped| {
            if let egui::Shape::Text(text) = &clipped.shape {
                Some(text.galley.job.text.clone())
            } else {
                None
            }
        }));
        out.drop_without_applying_deltas();

        assert!(
            painted_text
                .iter()
                .any(|text| text == "No HTTP traffic yet"),
            "the table should render the caller's empty-state text: {painted_text:?}"
        );
    }

    /// No part of a row at the lower edge, whatever the pane's height and
    /// with or without a horizontal scroll bar (#1704).
    #[test]
    fn a_long_table_ends_with_a_whole_row() {
        let rows: Vec<usize> = (0..200).collect();
        for (n, height) in [300.0, 307.5, 311.0, 318.9].into_iter().enumerate() {
            for path_width in [100.0, 1200.0] {
                let ctx = egui::Context::default();
                crate::theme::apply_current(&ctx);
                let columns = [Column::new("Host", 100.0), Column::new("Path", path_width)];
                let mut state = TableState::default();
                let shown = std::cell::RefCell::new(Vec::new());
                for _ in 0..3 {
                    shown.borrow_mut().clear();
                    let raw = egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(
                            egui::Pos2::ZERO,
                            egui::vec2(500.0, height + 40.0),
                        )),
                        ..Default::default()
                    };
                    ctx.run_ui(raw, |ui| {
                        table_body(
                            ui,
                            &format!("whole-rows-{n}"),
                            &columns,
                            &rows,
                            &mut state,
                            19.0,
                            height,
                            &mut |_, ui| {
                                let row = ui.max_rect();
                                let seen = ui.clip_rect().intersect(row).height();
                                shown.borrow_mut().push((row.height(), seen));
                            },
                        );
                    })
                    .drop_without_applying_deltas();
                }
                let shown = shown.into_inner();
                let cut: Vec<_> = shown
                    .iter()
                    .filter(|(all, seen)| *seen > 0.5 && *seen < all - 0.5)
                    .collect();
                assert!(cut.is_empty(), "{height} {path_width}: {cut:?}");
                let whole = shown.iter().filter(|(_, seen)| *seen > 0.5).count();
                assert!(whole >= 14, "{height} {path_width}: {whole} rows");
            }
        }
    }

    /// The wheel stops anywhere; the body then settles on a whole row (#1704),
    /// and a selection revealed by the keyboard still gets where it was going.
    #[test]
    fn a_scrolled_table_comes_to_rest_on_a_whole_row() {
        const ROW: f32 = 19.0;
        let rows: Vec<usize> = (0..200).collect();
        let columns = [Column::new("Host", 100.0)];
        let ctx = egui::Context::default();
        crate::theme::apply_current(&ctx);
        let mut state = TableState::default();
        let mut time = 0.0;
        let mut frame = |state: &mut TableState, events: Vec<egui::Event>| {
            time += 1.0 / 60.0;
            let shown = std::cell::RefCell::new(Vec::new());
            let raw = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(500.0, 340.0),
                )),
                time: Some(time),
                events,
                ..Default::default()
            };
            ctx.run_ui(raw, |ui| {
                table_body(
                    ui,
                    "settle",
                    &columns,
                    &rows,
                    state,
                    ROW,
                    300.0,
                    &mut |r, ui| {
                        let row = ui.max_rect();
                        let seen = ui.clip_rect().intersect(row).height();
                        if seen > 0.5 {
                            shown.borrow_mut().push((*r, seen));
                        }
                    },
                );
            })
            .drop_without_applying_deltas();
            shown.into_inner()
        };
        let whole = |shown: &[(usize, f32)]| shown.iter().all(|(_, seen)| *seen > ROW - 0.5);
        frame(
            &mut state,
            vec![egui::Event::PointerMoved(egui::pos2(100.0, 150.0))],
        );
        let mut cut_on_the_way = false;
        for notch in [-31.0, -47.0, 25.0] {
            let mut shown = frame(
                &mut state,
                vec![egui::Event::MouseWheel {
                    unit: egui::MouseWheelUnit::Point,
                    delta: egui::vec2(0.0, notch),
                    phase: egui::TouchPhase::Move,
                    source: egui::MouseWheelSource::Wheel,
                    modifiers: egui::Modifiers::default(),
                }],
            );
            for _ in 0..120 {
                cut_on_the_way |= !whole(&shown);
                shown = frame(&mut state, Vec::new());
            }
            assert!(whole(&shown), "after {notch}: {shown:?}");
            assert!(shown[0].0 > 0, "after {notch}: the table scrolled");
        }
        assert!(cut_on_the_way, "the wheel was not smoothed or did nothing");

        state.reveal_row = Some(150);
        let mut shown = Vec::new();
        for _ in 0..180 {
            shown = frame(&mut state, Vec::new());
        }
        assert!(shown.iter().any(|(r, _)| *r == 150), "{shown:?}");
        assert!(whole(&shown), "{shown:?}");
    }

    #[test]
    fn empty_table_resets_horizontal_scroll_before_showing_recovery_action() {
        let ctx = egui::Context::default();
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(300.0, 480.0));
        let columns = [Column::new("Host", 100.0), Column::new("Path", 1200.0)];
        let rows: [usize; 0] = [];
        let mut state = TableState::default();
        let table_id = "empty-horizontal-offset";
        let scroll_id = std::cell::Cell::new(None);

        let seeded = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            },
            |ui| {
                egui::CentralPanel::default().show(ui, |ui| {
                    ui.push_id(("table_scope", table_id), |ui| {
                        let output = egui::ScrollArea::horizontal()
                            .id_salt(("hscroll", table_id))
                            .horizontal_scroll_offset(400.0)
                            .show(ui, |ui| ui.set_width(1400.0));
                        scroll_id.set(Some(output.id));
                    });
                });
            },
        );
        seeded.drop_without_applying_deltas();
        let scroll_id = scroll_id.get().expect("the table scroll area has an id");
        let seeded_offset = egui::scroll_area::State::load(&ctx, scroll_id)
            .expect("the seeded scroll area stores its state")
            .clamped_offset()
            .x;
        assert!(seeded_offset > 0.0, "precondition: start scrolled right");

        let action_rect = std::cell::Cell::new(None);
        let viewport_rect = std::cell::Cell::new(None);
        let rendered = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            },
            |ui| {
                egui::CentralPanel::default().show(ui, |ui| {
                    table_body_with_empty(
                        ui,
                        table_id,
                        &columns,
                        &rows,
                        &mut state,
                        19.0,
                        300.0,
                        &mut |_, _| {},
                        &mut |ui| {
                            action_rect.set(Some(ui.button("Show all history").rect));
                            viewport_rect.set(Some(ui.clip_rect()));
                        },
                    );
                });
            },
        );
        rendered.drop_without_applying_deltas();

        let offset = egui::scroll_area::State::load(&ctx, scroll_id)
            .expect("the empty table keeps its scroll area state")
            .clamped_offset()
            .x;
        assert_eq!(offset, 0.0, "an empty table should reset horizontal scroll");
        let action_center = action_rect
            .get()
            .expect("the recovery action should be rendered")
            .center();
        let viewport = viewport_rect.get().expect("the table has a viewport");
        assert!(
            viewport.contains(action_center),
            "the recovery action must remain visible after horizontal scrolling"
        );
    }

    #[test]
    fn empty_filter_returns_every_row() {
        let data = rows();
        let state = TableState::new();
        assert_eq!(
            filter_rows(&data, &state, |r| r.2.clone()).len(),
            data.len()
        );
    }

    /// A right-click notes the cell under it and its row, for "Copy cell"
    /// and "Copy row"; a hidden column is in neither.
    #[test]
    fn a_right_click_notes_its_cell_and_row() {
        let ctx = egui::Context::default();
        let cols = [
            Column::new("Host", 120.0),
            Column::new("Secret", 80.0),
            Column::new("Path", 200.0),
        ];
        // (`hidden` holds, per column, whether it is shown.)
        let st = TableState {
            hidden: vec![true, false, true],
            ..Default::default()
        };
        let rows = ["/a", "/b", "/c"];
        let found = std::cell::Cell::new(None);
        let frame = |events: Vec<egui::Event>| {
            let view = st.view();
            let out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(600.0, 300.0),
                    )),
                    events,
                    ..Default::default()
                },
                |ui| {
                    egui::CentralPanel::default().show(ui, |ui| {
                        for (n, path) in rows.iter().enumerate() {
                            let row = ui
                                .horizontal(|ui| {
                                    cells(
                                        ui,
                                        &cols,
                                        &view,
                                        19.0,
                                        &[
                                            (0, format!("host{n}"), None),
                                            (1, "hidden".into(), None),
                                            (2, (*path).to_string(), None),
                                        ],
                                    );
                                })
                                .response;
                            if n == 1 {
                                found.set(Some(row.rect));
                            }
                        }
                    });
                },
            );
            out.drop_without_applying_deltas();
        };
        frame(Vec::new());
        let row: egui::Rect = found.get().expect("the second row");
        // In the Path cell of the second row (the hidden column takes no room).
        let at = egui::pos2(row.left() + 120.0 + DIVIDER + 30.0, row.center().y);
        frame(vec![egui::Event::PointerMoved(at)]);
        frame(vec![egui::Event::PointerButton {
            pos: at,
            button: egui::PointerButton::Secondary,
            pressed: true,
            modifiers: egui::Modifiers::NONE,
        }]);
        let got = ctx
            .data(|d| d.get_temp::<Picked>(picked_id()))
            .expect("a pick");
        assert_eq!(got.column, "Path");
        assert_eq!(got.cell.as_deref(), Some("/b"));
        assert_eq!(got.row.as_deref(), Some("host1\t/b"));
    }
}
