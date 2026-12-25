//! Quick search (#2097, Burp 2026.12): Ctrl+K or the box in the title bar
//! finds a Repeater or Intruder tab, a Collaborator interaction or an
//! Organizer item by its title, URL, notes or request headers, and shows what
//! a pasted value says: Base64, hex, a JWT, a Unix time.

use crate::background_view::{Build, FRAME_ROWS, Stop};
use crate::nav::Tab;
use crate::{App, feedback, theme};
use eframe::egui::{self, Key, Modifiers, RichText};
use std::sync::Arc;

/// Results on screen; the rest is counted.
const MAX_SHOWN: usize = 50;

/// How high the list of results may be.
const LIST_HEIGHT: f32 = 420.0;

/// Bytes of a request that are looked through: its first line and headers.
const MAX_HEAD: usize = 64 * 1024;

/// Characters of a line or a value that are shown.
const MAX_CHARS: usize = 160;

/// Where an item is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    /// The tab with this id.
    Repeater(u64),
    /// The tab at this position.
    Intruder(usize),
    Collaborator(u64),
    Organizer(u64),
}

impl Place {
    fn tool(self) -> &'static str {
        match self {
            Place::Repeater(_) => "Repeater",
            Place::Intruder(_) => "Intruder",
            Place::Collaborator(_) => "Collaborator",
            Place::Organizer(_) => "Organizer",
        }
    }
}

/// An item as its tool has it.
struct Item {
    place: Place,
    title: String,
    url: String,
    note: String,
    request: Arc<str>,
}

/// An item ready to be searched: its parts in lower case, the best first.
struct Entry {
    place: Place,
    title: String,
    url: String,
    /// Title, URL, notes, and the head of the request.
    parts: [String; 4],
    /// The notes and the head as they are written, to be shown.
    written: [String; 2],
}

impl Entry {
    fn of(item: Item) -> Entry {
        let mut most = item.request.len().min(MAX_HEAD);
        while !item.request.is_char_boundary(most) {
            most -= 1;
        }
        let request = &item.request[..most];
        let end = ["\r\n\r\n", "\n\n"]
            .iter()
            .filter_map(|e| request.find(e))
            .min();
        let head = &request[..end.unwrap_or(request.len())];
        Entry {
            parts: [&item.title, &item.url, &item.note, head].map(str::to_lowercase),
            written: [item.note.clone(), head.to_string()],
            place: item.place,
            title: item.title,
            url: item.url,
        }
    }

    /// The part that has the last of the `words` to be found, the best one
    /// for each, and None when a word is nowhere.
    fn finds(&self, words: &[String]) -> Option<usize> {
        let part = |word: &String| self.parts.iter().position(|p| p.contains(word.as_str()));
        words
            .iter()
            .map(part)
            .try_fold(0, |worst, at| Some(worst.max(at?)))
    }

    /// The line of the notes or the headers that was found, for a result
    /// whose title and URL do not say why it is one.
    fn why(&self, part: usize, words: &[String]) -> Option<String> {
        if part < 2 {
            return None;
        }
        let mut lines = self.written[part - 2].lines();
        let line = lines.find(|line| {
            let line = line.to_lowercase();
            words.iter().any(|w| line.contains(w.as_str()))
        })?;
        Some(shortened(line.trim()))
    }
}

fn shortened(text: &str) -> String {
    let mut out: String = text.chars().take(MAX_CHARS).collect();
    if out.len() < text.len() {
        out.push('\u{2026}');
    }
    out
}

/// The words of a query, all of which an entry has to have.
fn words(query: &str) -> Vec<String> {
    query.split_whitespace().map(str::to_lowercase).collect()
}

/// What the query finds: which entries, in which part, the best first.
fn search(entries: &[Entry], query: &str) -> Vec<(usize, usize)> {
    let words = words(query);
    if words.is_empty() {
        return Vec::new();
    }
    let found = entries.iter().enumerate();
    let mut found: Vec<(usize, usize)> = found
        .filter_map(|(n, entry)| Some((n, entry.finds(&words)?)))
        .collect();
    found.sort_by_key(|(_, part)| *part);
    found
}

/// What a pasted value says, as (what it is, the text).
pub fn decoded(value: &str) -> Vec<(String, String)> {
    let value = value.trim();
    let mut out = Vec::new();
    if let Some((unit, time)) = unix_time(value) {
        out.push((format!("Unix time in {unit}"), time));
    }
    if let Some(token) = webprobe_core::jwt::Jwt::parse(value) {
        let pretty = |json: &serde_json::Value| {
            serde_json::to_string_pretty(json).unwrap_or_else(|_| json.to_string())
        };
        let header = serde_json::Value::Object(token.header.clone());
        out.push(("JWT header".into(), pretty(&header)));
        match serde_json::from_slice::<serde_json::Value>(&token.payload()) {
            Ok(claims) => {
                out.push(("JWT claims".into(), pretty(&claims)));
                for (name, what) in [
                    ("iat", "issued"),
                    ("nbf", "valid from"),
                    ("exp", "valid until"),
                ] {
                    let at = claims.get(name).and_then(serde_json::Value::as_u64);
                    if let Some((_, time)) = at.and_then(|at| unix_time(&at.to_string())) {
                        out.push((format!("JWT {what} ({name})"), time));
                    }
                }
            }
            Err(_) => {
                let text = String::from_utf8_lossy(&token.payload()).into_owned();
                out.push(("JWT payload".into(), text));
            }
        }
        return out;
    }
    if let Some((undone, text)) = crate::hover_decode::decoded(value) {
        out.push((undone, text));
    }
    out
}

/// `text` as a Unix time from 2001 to 2100: in seconds, or, with three or six
/// digits more, in milli- or microseconds.
fn unix_time(text: &str) -> Option<(&'static str, String)> {
    if !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (unit, scale) = match text.len() {
        10 => ("seconds", 1),
        13 => ("milliseconds", 1_000),
        16 => ("microseconds", 1_000_000),
        _ => return None,
    };
    let seconds = text.parse::<u64>().ok()? / scale;
    (seconds < 4_102_444_800).then(|| {
        let time = crate::timefmt::format_time(seconds, crate::ui_prefs::TimeFormat::Iso);
        (unit, format!("{time} UTC"))
    })
}

/// What a row does when it is chosen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Choice {
    Go(Place),
    Copy(String),
}

/// What a query found.
struct Results {
    query: String,
    /// Which entries, and in which part of them.
    found: Vec<(usize, usize)>,
    decoded: Vec<(String, String)>,
}

/// A row on screen.
struct Row {
    choice: Choice,
    /// The tool an item is in, or what was decoded.
    what: String,
    text: String,
    /// The line that was found, when the text does not have it.
    why: Option<String>,
}

/// The window's state.
#[derive(Default)]
pub struct QuickSearch {
    open: bool,
    pub query: String,
    sel: usize,
    /// The items as they were when it was opened.
    entries: Option<Arc<Vec<Entry>>>,
    build: Build<Vec<Entry>>,
    /// What waits to be made ready, once.
    items: Option<Vec<Item>>,
    results: Option<Results>,
}

impl QuickSearch {
    pub fn is_open(&self) -> bool {
        self.open
    }

    fn close(&mut self) {
        *self = QuickSearch::default();
    }

    /// The results for the query, worked out once for each.
    fn refresh(&mut self, ctx: &egui::Context) {
        if self.entries.is_none() {
            let items = self.items.take();
            let rows = items.as_ref().map_or(FRAME_ROWS + 1, Vec::len);
            let make = move |stop: &Stop| {
                let items = items.unwrap_or_default().into_iter();
                items
                    .take_while(|_| !stop.is_set())
                    .map(Entry::of)
                    .collect()
            };
            self.entries = (self.build)
                .get(ctx, "quick-search", "", rows, make)
                .map(Arc::new);
            self.results = None;
        }
        if self.results.as_ref().is_none_or(|r| r.query != self.query) {
            if self.results.is_some() {
                self.sel = 0;
            }
            let entries = self.entries.as_deref().map_or(&[][..], Vec::as_slice);
            self.results = Some(Results {
                query: self.query.clone(),
                found: search(entries, &self.query),
                decoded: decoded(&self.query),
            });
        }
    }

    /// The rows on screen, and how many results are left out.
    fn rows(&self) -> (Vec<Row>, usize) {
        let Some(results) = &self.results else {
            return (Vec::new(), 0);
        };
        let words = words(&results.query);
        let decoded = results.decoded.iter().map(|(what, text)| Row {
            choice: Choice::Copy(text.clone()),
            what: what.clone(),
            text: text.clone(),
            why: None,
        });
        let entries = self.entries.as_deref().map_or(&[][..], Vec::as_slice);
        let found = results.found.iter().take(MAX_SHOWN);
        let found = found.filter_map(|&(n, part)| Some((entries.get(n)?, part)));
        let found = found.map(|(entry, part)| {
            let text = match (entry.title.as_str(), entry.url.as_str()) {
                (title, "") => title.to_string(),
                ("", url) => url.to_string(),
                (title, url) => format!("{title}  \u{b7}  {url}"),
            };
            Row {
                choice: Choice::Go(entry.place),
                what: entry.place.tool().to_string(),
                text: shortened(&text),
                why: entry.why(part, &words),
            }
        });
        let left_out = results.found.len().saturating_sub(MAX_SHOWN);
        // Items first: a pasted URL with an escape in it is decoded too, and
        // Enter has to open its tab.
        (found.chain(decoded).collect(), left_out)
    }
}

/// Open it, over the items the tools have now.
pub fn open(app: &mut App) {
    let items = items(app);
    // One of the two at a time: both take what is typed.
    app.shell.palette.open = false;
    app.shell.quick_search = QuickSearch {
        open: true,
        items: Some(items),
        ..QuickSearch::default()
    };
}

fn items(app: &App) -> Vec<Item> {
    use crate::repeater_ops::{Service, request_url};
    let mut out = Vec::new();
    for tab in app.shared.repeaters.lock().iter() {
        let service = Service::new(&tab.host, tab.port, tab.https);
        let url = match (tab.host.trim().is_empty(), tab.request.is_empty()) {
            (true, _) => String::new(),
            (_, true) => service.origin(),
            _ => request_url(&tab.request, &service),
        };
        out.push(Item {
            place: Place::Repeater(tab.id),
            title: tab.name.clone(),
            url,
            note: String::new(),
            request: tab.request.as_str().into(),
        });
    }
    let names = app.intr.tab_names();
    let active = (app.intr.active_tab(), &app.intr);
    for (at, view) in app.intr.parked_views().chain([active]) {
        if view.req.trim().is_empty() && view.target.trim().is_empty() {
            continue;
        }
        let path = view.req.split_whitespace().nth(1).unwrap_or_default();
        let url = if path.starts_with('/') {
            format!("{}{path}", view.target.trim_end_matches('/'))
        } else {
            view.target.clone()
        };
        out.push(Item {
            place: Place::Intruder(at),
            title: names.get(at).cloned().unwrap_or_default(),
            url,
            note: String::new(),
            request: view.req.as_str().into(),
        });
    }
    {
        let collaborator = app.collab_state.lock();
        for i in collaborator.interactions().iter().rev() {
            let request = i.http().map(|http| {
                let headers = http.headers.iter().map(|(n, v)| format!("{n}: {v}\n"));
                let first = format!("{} {} {}\n", http.method, http.target, http.version);
                first + &headers.collect::<String>()
            });
            out.push(Item {
                place: Place::Collaborator(i.id),
                title: format!("{} from {}", i.headline(), i.source),
                url: i.token.clone().unwrap_or_default(),
                note: collaborator
                    .comments
                    .get(&i.id)
                    .cloned()
                    .unwrap_or_default(),
                request: request.unwrap_or_default().into(),
            });
        }
    }
    for item in app.shared.organizer().lock().list() {
        let (host, port, https) = item.http_service();
        out.push(Item {
            place: Place::Organizer(item.id),
            title: item.name.clone(),
            url: request_url(&item.request, &Service::new(&host, port, https)),
            note: item.note.clone(),
            request: item.request.clone(),
        });
    }
    out
}

/// Show the item; false when it is gone.
pub fn go(app: &mut App, ctx: &egui::Context, place: Place) -> bool {
    match place {
        Place::Repeater(id) => {
            let at = app.shared.repeaters.lock().iter().position(|t| t.id == id);
            let Some(at) = at else { return false };
            app.repeater.sel = at;
            app.tab = Tab::Repeater;
        }
        Place::Intruder(at) => {
            if at >= app.intr.tab_names().len() {
                return false;
            }
            app.intr.switch_tab(at);
            app.tab = Tab::Intruder;
        }
        Place::Collaborator(id) => {
            let mut collaborator = app.collab_state.lock();
            if collaborator.interactions().iter().all(|i| i.id != id) {
                return false;
            }
            collaborator.selected = Some(id);
            // Past its first page, which has no table.
            collaborator.ui_started = true;
            drop(collaborator);
            app.tab = Tab::Collaborator;
        }
        Place::Organizer(id) => {
            let organizer = app.shared.organizer();
            let organizer = organizer.lock();
            let Some(item) = organizer.items.iter().find(|i| i.id == id) else {
                return false;
            };
            app.org.show(ctx, item);
            app.tab = Tab::Organizer;
        }
    }
    true
}

/// Draw it, and do what is chosen in it.
pub fn window(app: &mut App, ctx: &egui::Context) {
    if app.shell.palette.open {
        // It was opened after this.
        app.shell.quick_search.close();
    }
    if !app.shell.quick_search.open {
        return;
    }
    // It is drawn over every window: Escape closes it, not them.
    crate::dialog::claim_keys(ctx);
    let search = &mut app.shell.quick_search;
    search.refresh(ctx);
    let (rows, left_out) = search.rows();
    search.sel = search.sel.min(rows.len().saturating_sub(1));
    let (mut close, mut chosen, mut moved) = (false, None, false);
    ctx.input_mut(|i| {
        close = i.consume_key(Modifiers::NONE, Key::Escape);
        if i.consume_key(Modifiers::NONE, Key::ArrowDown) && search.sel + 1 < rows.len() {
            search.sel += 1;
            moved = true;
        }
        if i.consume_key(Modifiers::NONE, Key::ArrowUp) {
            search.sel = search.sel.saturating_sub(1);
            moved = true;
        }
        if i.consume_key(Modifiers::NONE, Key::Enter) {
            chosen = rows.get(search.sel).map(|row| row.choice.clone());
        }
    });
    let area = egui::Area::new(egui::Id::unique("quick_search"))
        .anchor(egui::Align2::CENTER_TOP, egui::vec2(0.0, 40.0))
        .order(egui::Order::Foreground)
        .show(ctx, |ui| {
            let frame = egui::Frame::popup(ui.style())
                .fill(theme::chrome())
                .stroke(egui::Stroke::new(1.0, theme::line_strong()));
            frame.show(ui, |ui| {
                ui.set_width(640.0);
                let edit = egui::TextEdit::singleline(&mut search.query)
                    .hint_text("Search Repeater, Intruder, Collaborator and Organizer, or paste a value to decode")
                    .desired_width(f32::INFINITY);
                ui.add(edit).request_focus();
                ui.add_space(theme::SPACE_XS);
                let faint = |text: String| RichText::new(text).size(12.0).color(theme::ink_faint());
                if search.entries.is_none() {
                    ui.label(faint("Reading the items...".into()));
                } else if search.query.trim().is_empty() {
                    ui.label(faint("By title, URL, notes or request headers. Enter opens the item, or copies the decoded value.".into()));
                } else if rows.is_empty() {
                    ui.label(faint("Nothing found".into()));
                }
                egui::ScrollArea::vertical()
                    .max_height(LIST_HEIGHT)
                    // The window grows with what it shows, up to that.
                    .min_scrolled_height(LIST_HEIGHT)
                    .auto_shrink([false, true]).show(ui, |ui| {
                    for (n, row) in rows.iter().enumerate() {
                        let selected = n == search.sel;
                        let mut job = egui::text::LayoutJob::default();
                        let mut add = |text: &str, ink| {
                            let font = egui::FontId::proportional(12.5);
                            job.append(text, 0.0, egui::TextFormat::simple(font, ink));
                        };
                        let gap = if row.text.contains('\n') { "\n" } else { "   " };
                        add(&format!("{}{gap}", row.what), theme::ink_faint());
                        add(&row.text, if selected { theme::ink() } else { theme::ink_dim() });
                        if let Some(why) = &row.why {
                            add(&format!("\n{why}"), theme::ink_faint());
                        }
                        let shown = ui.selectable_label(selected, job);
                        if selected && moved {
                            shown.scroll_to_me(None);
                        }
                        if shown.clicked() {
                            chosen = Some(row.choice.clone());
                        }
                    }
                    if left_out > 0 {
                        ui.label(faint(format!("and {left_out} more: type more of it")));
                    }
                });
            });
        });
    let outside = ctx.input(|i| {
        let at = i.pointer.interact_pos();
        i.pointer.any_pressed() && at.is_some_and(|at| !area.response.rect.contains(at))
    });
    if close || outside || chosen.is_some() {
        app.shell.quick_search.close();
    }
    match chosen {
        Some(Choice::Copy(text)) => {
            ctx.copy_text(text);
            feedback::toast(feedback::Level::Success, "Copied the decoded value");
        }
        Some(Choice::Go(place)) if !go(app, ctx, place) => {
            feedback::toast(feedback::Level::Warn, "The item is not there any more");
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net;
    use crate::organizer::Status;

    fn tab(id: u64, name: &str, request: &str) -> net::RepTab {
        net::RepTab {
            id,
            name: name.into(),
            host: "shop.test".into(),
            port: 443,
            https: true,
            request: request.into(),
            response: None,
            result_line: String::new(),
            history: Vec::new(),
            response_sources: Vec::new(),
            hist_pos: 0,
            ws: None,
        }
    }

    /// An app with something in three of the tools, and the Organizer's item.
    fn app() -> (App, u64) {
        let mut app = App::new(net::Shared::in_memory());
        *app.shared.repeaters.lock() = vec![
            tab(
                7,
                "login",
                "GET /login HTTP/1.1\r\nHost: shop.test\r\n\r\nneedle-body",
            ),
            tab(
                9,
                "2",
                "GET /cart?id=1 HTTP/1.1\r\nX-Trace: Needle-Head\r\n\r\n",
            ),
        ];
        app.intr.target = "https://pay.test".into();
        app.intr.req = "POST /charge HTTP/1.1\r\nHost: pay.test\r\n\r\n".into();
        app.intr.new_tab(Some("second".into()));
        let item = {
            let organizer = app.shared.organizer();
            let mut organizer = organizer.lock();
            let collection = organizer.add_collection("Later");
            let request = "GET /admin HTTP/1.1\r\nHost: org.test\r\n\r\n";
            let id = organizer.add("GET /admin", "ask about the discount", request, "", 1);
            let at = organizer.items.iter_mut().find(|i| i.id == id).unwrap();
            at.collection = collection;
            id
        };
        (app, item)
    }

    fn find(app: &App, query: &str) -> Vec<Place> {
        let entries: Vec<Entry> = items(app).into_iter().map(Entry::of).collect();
        let found = search(&entries, query);
        found.into_iter().map(|(n, _)| entries[n].place).collect()
    }

    #[test]
    fn items_are_found_by_title_url_notes_and_headers() {
        let (app, item) = app();
        assert_eq!(find(&app, "LOGIN"), [Place::Repeater(7)]);
        assert_eq!(find(&app, "shop.test/cart"), [Place::Repeater(9)]);
        assert_eq!(find(&app, "x-trace: needle"), [Place::Repeater(9)]);
        assert!(find(&app, "needle-body").is_empty(), "not the body");
        assert_eq!(find(&app, "pay.test/charge"), [Place::Intruder(0)]);
        assert_eq!(find(&app, "discount"), [Place::Organizer(item)]);
        assert_eq!(find(&app, "admin org.test"), [Place::Organizer(item)]);
        assert!(find(&app, "admin shop.test").is_empty(), "all words");
        assert!(find(&app, "  ").is_empty());
    }

    #[test]
    fn a_title_comes_before_a_header_and_a_header_says_why() {
        let entry = |title: &str, request: &str| {
            Entry::of(Item {
                place: Place::Repeater(1),
                title: title.into(),
                url: "https://a.test/".into(),
                note: String::new(),
                request: request.into(),
            })
        };
        let entries = [
            entry("one", "GET / HTTP/1.1\nCookie: Admin=1\n\n"),
            entry("Admin", "GET / HTTP/1.1\n\n"),
        ];
        assert_eq!(search(&entries, "admin"), [(1, 0), (0, 3)]);
        let words = words("admin");
        assert_eq!(
            entries[0].why(3, &words).as_deref(),
            Some("Cookie: Admin=1")
        );
        assert_eq!(entries[1].why(0, &words), None);
    }

    #[test]
    fn a_result_is_shown_in_its_tool() {
        let ctx = egui::Context::default();
        let (mut app, item) = app();
        assert!(go(&mut app, &ctx, Place::Repeater(9)));
        assert_eq!((app.tab, app.repeater.sel), (Tab::Repeater, 1));
        assert!(go(&mut app, &ctx, Place::Intruder(0)));
        assert_eq!((app.tab, app.intr.active_tab()), (Tab::Intruder, 0));
        assert_eq!(app.intr.target, "https://pay.test");
        // The Organizer's filters hide it: they go.
        app.org.search = "nothing has this".into();
        let status = crate::org_view::status_filter_id();
        ctx.data_mut(|d| d.insert_temp(status, Some(Status::Done)));
        assert!(go(&mut app, &ctx, Place::Organizer(item)));
        assert_eq!((app.tab, app.org.sel), (Tab::Organizer, Some(item)));
        assert!(app.org.coll != 0 && app.org.tab == 1 && app.org.search.is_empty());
        let left = ctx.data(|d| d.get_temp::<Option<Status>>(status));
        assert_eq!(left.flatten(), None);
        // A filter that does not hide it stays.
        app.org.search = "admin".into();
        assert!(go(&mut app, &ctx, Place::Organizer(item)));
        assert_eq!(app.org.search, "admin");
        for gone in [
            Place::Repeater(99),
            Place::Intruder(5),
            Place::Collaborator(1),
            Place::Organizer(99),
        ] {
            assert!(!go(&mut app, &ctx, gone), "{gone:?}");
        }
        assert_eq!(app.tab, Tab::Organizer);
    }

    /// An interaction with the loopback listener, by its payload, a header
    /// and the user's comment.
    #[test]
    fn a_collaborator_interaction_is_found_and_selected() {
        use std::io::{Read, Write};
        let (mut app, _) = app();
        let port = app.collab_state.lock().start_http_on(0).unwrap();
        let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        let request = "GET /from-the-target HTTP/1.1\r\nHost: x\r\nX-Agent: Fetcher\r\nConnection: close\r\n\r\n";
        stream.write_all(request.as_bytes()).unwrap();
        let _ = stream.read_to_end(&mut Vec::new());
        let end = std::time::Instant::now() + std::time::Duration::from_secs(20);
        let id = loop {
            if let Some(i) = app.collab_state.lock().interactions().first() {
                break i.id;
            }
            assert!(std::time::Instant::now() < end, "nothing was recorded");
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        (app.collab_state.lock().comments).insert(id, "the export job".into());
        for query in ["from-the-target", "x-agent: fetcher", "export job"] {
            assert_eq!(find(&app, query), [Place::Collaborator(id)], "{query}");
        }
        assert!(go(
            &mut app,
            &egui::Context::default(),
            Place::Collaborator(id)
        ));
        assert_eq!(app.tab, Tab::Collaborator);
        let mut collaborator = app.collab_state.lock();
        assert_eq!(collaborator.selected, Some(id));
        collaborator.stop_all();
    }

    #[test]
    fn a_pasted_value_is_decoded() {
        let one = |value: &str| {
            let found = decoded(value);
            assert_eq!(found.len(), 1, "{found:?}");
            found.into_iter().next().unwrap()
        };
        let pair = |a: &str, b: &str| (a.to_string(), b.to_string());
        assert_eq!(one(" SGVsbG8gdGhlcmU= "), pair("Base64", "Hello there"));
        assert_eq!(one("48656c6c6f21"), pair("hex", "Hello!"));
        let time = "2026-12-25 12:00:00 UTC";
        assert_eq!(one("1798200000"), pair("Unix time in seconds", time));
        assert_eq!(
            one("1798200000123"),
            pair("Unix time in milliseconds", time)
        );
        // {"alg":"none"} . {"sub":"ann","exp":1798200000}
        let jwt = decoded("eyJhbGciOiJub25lIn0.eyJzdWIiOiJhbm4iLCJleHAiOjE3OTgyMDAwMDB9.");
        let what: Vec<&str> = jwt.iter().map(|(what, _)| what.as_str()).collect();
        assert_eq!(what, ["JWT header", "JWT claims", "JWT valid until (exp)"]);
        assert!(jwt[1].1.contains("\"sub\": \"ann\""));
        assert_eq!(jwt[2].1, time);
        for plain in ["", "login", "shop.test", "12345", "9999999999"] {
            assert_eq!(decoded(plain), [], "{plain}");
        }
    }

    /// Ctrl+K, a word and Enter, in the whole window.
    #[test]
    fn typing_and_enter_open_the_item() {
        let (mut app, _) = app();
        app.shell.shortcuts = crate::shortcuts::Shortcuts::with_defaults();
        let ctx = egui::Context::default();
        let key = |key, modifiers| egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers,
        };
        let frame = |app: &mut App, events: Vec<egui::Event>| {
            let size = egui::vec2(1440.0, 900.0);
            let raw = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
                events,
                ..Default::default()
            };
            let out = ctx.run_ui(raw, |ui| crate::ui::show(app, ui));
            out.drop_without_applying_deltas();
        };
        frame(&mut app, vec![]);
        frame(&mut app, vec![key(Key::K, Modifiers::COMMAND)]);
        assert!(app.shell.quick_search.open && !app.shell.palette.open);
        frame(&mut app, vec![]);
        frame(&mut app, vec![egui::Event::Text("cart".into())]);
        assert_eq!(app.shell.quick_search.query, "cart");
        frame(&mut app, vec![key(Key::Enter, Modifiers::NONE)]);
        assert!(!app.shell.quick_search.open);
        assert_eq!((app.tab, app.repeater.sel), (Tab::Repeater, 1));
        frame(&mut app, vec![key(Key::K, Modifiers::COMMAND)]);
        frame(&mut app, vec![key(Key::Escape, Modifiers::NONE)]);
        assert!(!app.shell.quick_search.open);
        // Each closes the other, and has what is typed next to itself.
        let shift = Modifiers::COMMAND | Modifiers::SHIFT;
        frame(&mut app, vec![key(Key::K, Modifiers::COMMAND)]);
        frame(&mut app, vec![key(Key::K, shift)]);
        frame(&mut app, vec![]);
        frame(&mut app, vec![egui::Event::Text("proxy".into())]);
        assert!(app.shell.palette.open && !app.shell.quick_search.open);
        assert_eq!(app.shell.palette.query, "proxy");
        frame(&mut app, vec![key(Key::K, Modifiers::COMMAND)]);
        frame(&mut app, vec![]);
        frame(&mut app, vec![egui::Event::Text("cart".into())]);
        assert!(app.shell.quick_search.open && !app.shell.palette.open);
        assert_eq!(app.shell.quick_search.query, "cart");
        // A pasted URL that can be decoded still opens its tab.
        app.shared.repeaters.lock()[0].request = "GET /s?q=a%20b HTTP/1.1\r\n\r\n".into();
        open(&mut app);
        frame(&mut app, vec![]);
        let url = "https://shop.test/s?q=a%20b";
        assert!(!decoded(url).is_empty());
        frame(&mut app, vec![egui::Event::Paste(url.into())]);
        frame(&mut app, vec![key(Key::Enter, Modifiers::NONE)]);
        assert_eq!((app.tab, app.repeater.sel), (Tab::Repeater, 0));
    }
}
