//! Engagement tools > GraphQL operations (NX-16): the queries, mutations and
//! subscriptions of a schema, and a request for each to Repeater, Intruder,
//! a scan, the site map or an API collection. A subscription also shows the
//! WebSocket messages that start it.

use std::sync::Arc;

use eframe::egui::{self, RichText, Ui};
use webprobe_core::graphql::{
    self, Built, DEFAULT_DEPTH, Endpoint, GraphqlError, MAX_DEPTH, Operation, SCHEMA_MAX_BYTES,
    Schema,
};

use crate::dialog::WindowExt as _;
use crate::feedback::{self, Level};
use crate::net::{HistEntry, HistRow, Shared};
use crate::sync::Mutex;
use crate::{App, table, theme};

const CHOOSER: &str = "graphql_schema_file";
/// Tabs "Send to Repeater" and "Send to Intruder" open at once at most.
const MAX_TABS: usize = 25;

#[derive(Default)]
pub struct State {
    pub open: Option<Box<Window>>,
}

struct Loaded {
    schema: Schema,
    ops: Vec<Operation>,
    /// The rows' ids, which are their places in `ops`.
    order: Vec<u64>,
    /// Each operation's arguments as the table shows them.
    args: Vec<String>,
    /// The cycles among the schema's types, written out, and whether
    /// there are more than are listed.
    cycles: (Vec<String>, bool),
    /// The same cycles, for a query that follows one.
    cycle_list: Vec<graphql::attacks::Cycle>,
    /// Names that point at something worth a look, written out one a line
    /// under their kind, how many there are, and whether there are more.
    interest: (String, usize, bool),
}

/// What the user asked of a cycle: a query that follows it round and round.
struct CycleForm {
    /// Which of the listed cycles.
    pick: usize,
    rounds: usize,
    /// "Build in Repeater" was pressed.
    asked: bool,
}

impl Default for CycleForm {
    fn default() -> Self {
        Self {
            pick: 0,
            rounds: graphql::attacks::DEFAULT_ROUNDS,
            asked: false,
        }
    }
}

/// The points of interest as the window shows them: each kind once, its
/// places under it.
fn interest_text(found: &[graphql::attacks::PointOfInterest]) -> String {
    let mut text = String::new();
    let mut kind = "";
    for point in found {
        if point.category != kind {
            kind = point.category;
            if !text.is_empty() {
                text.push('\n');
            }
            text.push_str(kind);
            text.push('\n');
        }
        text.push_str("  ");
        text.push_str(&point.place);
        text.push('\n');
    }
    text
}

/// What the user asked of an alias batch: one operation many times in one
/// request, each with another value for one argument.
struct BatchForm {
    argument: String,
    /// One value on each line.
    values: String,
    /// The most copies; small unless the user raises it.
    limit: usize,
    /// "Build in Repeater" was pressed.
    asked: bool,
}

impl Default for BatchForm {
    fn default() -> Self {
        Self {
            argument: String::new(),
            values: String::new(),
            limit: graphql::attacks::DEFAULT_ALIASES,
            asked: false,
        }
    }
}

/// A message of the branch the window was opened on: one that answers an
/// introspection query, with its schema, or else a GraphQL request.
struct Found {
    entry: HistRow,
    schema: Option<Schema>,
}

impl Found {
    /// The first of `rows` of each kind.
    fn among(rows: &[HistRow]) -> Option<Self> {
        let answer = |e: &HistRow| {
            let resp = e.resp_raw.as_deref().filter(|r| mentions_schema(r))?;
            Some(Found {
                entry: e.clone(),
                schema: Some(Schema::from_response(resp).ok()?),
            })
        };
        rows.iter().find_map(answer).or_else(|| {
            let asks = |e: &&HistRow| graphql::message::detect(&e.req_raw).is_some();
            rows.iter().find(asks).map(|e| Found {
                entry: e.clone(),
                schema: None,
            })
        })
    }
}

fn endpoint_of(e: &HistEntry) -> Endpoint {
    Endpoint::from_request(&e.req_raw, e.https, &e.host, e.port)
}

type Fetched = Arc<Mutex<Option<Result<Schema, GraphqlError>>>>;

pub struct Window {
    /// Where the requests go; typing another host drops the captured headers.
    url: String,
    /// The endpoint of the message the window was opened from.
    captured: Option<Endpoint>,
    depth: usize,
    batch: BatchForm,
    cycle: CycleForm,
    loaded: Option<Loaded>,
    /// Where the schema came from, in words.
    from: String,
    error: Option<String>,
    fetching: Option<Fetched>,
    /// The site map's message to open for, being looked for.
    searching: crate::background_job::Job<Option<Found>>,
    selected: table::MultiSelect,
    table: table::TableState,
    /// The selected operation written out, and what it was made for.
    /// The one selected operation written out, and for a subscription its
    /// WebSocket messages.
    preview: Option<((u64, usize), String, Option<String>)>,
    /// The payload of a subscription's first message, as typed: often a
    /// token. It lives in this window only and is saved with no project.
    init_payload: String,
}

/// Whether `resp` is worth parsing as an introspection answer.
fn mentions_schema(resp: &[u8]) -> bool {
    webprobe_core::util::find_sub(resp, b"__schema").is_some()
}

impl State {
    /// Open for the message `entry`: its response is read when it is an
    /// introspection answer, and its request gives the endpoint. Without a
    /// message, `url` is the endpoint.
    pub(crate) fn open_for(&mut self, entry: Option<&HistEntry>, url: &str) {
        let captured = entry.map(endpoint_of);
        let mut window = Window {
            url: captured
                .as_ref()
                .map_or_else(|| url.to_string(), Endpoint::url),
            captured,
            depth: DEFAULT_DEPTH,
            batch: BatchForm::default(),
            cycle: CycleForm::default(),
            loaded: None,
            from: String::new(),
            error: None,
            fetching: None,
            searching: Default::default(),
            selected: Default::default(),
            table: Default::default(),
            preview: None,
            // A token for one endpoint is not offered to the next.
            init_payload: String::new(),
        };
        if let Some(resp) = entry
            .and_then(|e| e.resp_raw.as_deref())
            .filter(|r| mentions_schema(r))
        {
            window.load(Schema::from_response(resp), "the response");
        }
        self.open = Some(Box::new(window));
    }

    /// Open for the branch `branch` of `origin`: from its first
    /// introspection answer, else from its first GraphQL request, which a
    /// worker looks for.
    pub(crate) fn open_for_branch(&mut self, shared: &Arc<Shared>, origin: &str, branch: &str) {
        self.open_for(None, &format!("{origin}{branch}"));
        let Some(window) = &mut self.open else { return };
        let site = shared.clone();
        let (origin, branch) = (origin.to_string(), branch.to_string());
        window.searching.start(shared, "graphql-search", move || {
            let rows = crate::site_index::site_entries(&site, |e| {
                crate::net::history_host_is(e, &origin)
                    && webprobe_core::sitemap_compare::path_in_branch(e.path(), &branch)
            });
            Found::among(&rows)
        });
    }
}

impl Window {
    fn load(&mut self, schema: Result<Schema, GraphqlError>, from: &str) {
        match schema {
            Ok(schema) => {
                let ops = schema.operations();
                self.from = from.to_string();
                self.error = None;
                self.selected = Default::default();
                self.preview = None;
                let cycles = schema.cycles();
                let (interest, more_interest) = schema.points_of_interest();
                self.cycle.pick = 0;
                self.loaded = Some(Loaded {
                    interest: (interest_text(&interest), interest.len(), more_interest),
                    cycle_list: cycles.found.clone(),
                    order: (0..ops.len() as u64).collect(),
                    args: ops.iter().map(Operation::args_text).collect(),
                    ops,
                    cycles: (
                        cycles.found.iter().map(ToString::to_string).collect(),
                        cycles.more,
                    ),
                    schema,
                });
            }
            Err(e) => self.error = Some(e.to_string()),
        }
    }

    fn endpoint(&self) -> Result<Endpoint, GraphqlError> {
        if let Some(captured) = &self.captured
            && captured.url() == self.url
        {
            return Ok(captured.clone());
        }
        let mut typed = Endpoint::from_url(&self.url)?;
        // The session's headers only ever go back to the server they came from.
        if let Some(c) = &self.captured
            && (c.https, c.port) == (typed.https, typed.port)
            && c.host.eq_ignore_ascii_case(&typed.host)
        {
            typed.headers = c.headers.clone();
        }
        Ok(typed)
    }

    /// Ask the server for its schema, on a worker thread.
    fn fetch(&mut self, shared: &Arc<crate::net::Shared>) {
        let endpoint = match self.endpoint() {
            Ok(e) => e,
            Err(e) => {
                self.error = Some(e.to_string());
                return;
            }
        };
        let out: Fetched = Default::default();
        let (slot, shared) = (out.clone(), shared.clone());
        self.error = None;
        self.fetching = Some(out);
        webprobe_core::util::spawn_contained("graphql-introspection", move || {
            let scope = shared.scope.lock().clone();
            let schema = graphql::fetch_introspection(&shared, &scope, &endpoint)
                .and_then(|(_, response)| Schema::from_response(&response));
            *slot.lock() = Some(schema);
        });
    }

    /// Go on from the message that was found, unless the user has.
    fn take_found(&mut self) {
        let Some(found) = self.searching.take().flatten() else {
            return;
        };
        if self.loaded.is_some() || self.fetching.is_some() {
            return;
        }
        let endpoint = endpoint_of(&found.entry);
        self.url = endpoint.url();
        self.captured = Some(endpoint);
        if let Some(schema) = found.schema {
            self.load(Ok(schema), "the response");
        }
    }

    fn poll(&mut self, ctx: &egui::Context) {
        self.take_found();
        let Some(slot) = &self.fetching else {
            return;
        };
        let done = slot.lock().take();
        match done {
            Some(schema) => {
                self.fetching = None;
                self.load(schema, "the introspection query");
            }
            None => ctx.request_repaint_after(std::time::Duration::from_millis(100)),
        }
    }

    /// The selected operations written out, in the table's order.
    fn built(&self) -> Result<(Endpoint, Vec<Built>), GraphqlError> {
        let endpoint = self.endpoint()?;
        let Some(loaded) = &self.loaded else {
            return Ok((endpoint, Vec::new()));
        };
        let built = loaded
            .ops
            .iter()
            .zip(&loaded.order)
            .filter(|(_, id)| self.selected.ids.contains(*id))
            .map(|(o, _)| loaded.schema.build(o.kind, &o.name, self.depth))
            .collect::<Result<_, _>>()?;
        Ok((endpoint, built))
    }

    /// The one selected operation, when it can be batched under aliases: a
    /// query or mutation that takes an argument.
    fn batchable(&self) -> Option<&Operation> {
        let loaded = self.loaded.as_ref()?;
        let [id] = self.selected.ids.iter().copied().collect::<Vec<_>>()[..] else {
            return None;
        };
        loaded
            .ops
            .get(usize::try_from(id).ok()?)
            .filter(|op| op.kind != graphql::OperationKind::Subscription && !op.args.is_empty())
    }

    /// The alias batch the form asks for, as a request for Repeater, and
    /// what to tell the user about it. Nothing is sent.
    fn alias_batch(&self) -> Result<(HistEntry, String), GraphqlError> {
        let endpoint = self.endpoint()?;
        let (Some(loaded), Some(op)) = (&self.loaded, self.batchable()) else {
            return Err(GraphqlError::NoOperation("selected".into()));
        };
        let values: Vec<String> = (self.batch.values.lines())
            .filter(|line| !line.is_empty())
            .map(str::to_string)
            .collect();
        let made = loaded.schema.alias_batch(
            op.kind,
            &op.name,
            self.depth,
            &self.batch.argument,
            &values,
            self.batch.limit,
        )?;
        let said = if made.left_out == 0 {
            format!(
                "{} copies of {} in one request, in Repeater",
                made.aliases, op.name
            )
        } else {
            format!(
                "{} copies of {} in one request, in Repeater; {} more values are left out by the limit",
                made.aliases, op.name, made.left_out
            )
        };
        Ok((endpoint.entry(endpoint.request(&made.built)), said))
    }

    /// A query that follows the picked cycle, as a request for Repeater,
    /// and what to tell the user about it. Nothing is sent.
    fn cycle_query(&self) -> Result<(HistEntry, String), GraphqlError> {
        let endpoint = self.endpoint()?;
        let cycle =
            (self.loaded.as_ref()).and_then(|l| Some((l, l.cycle_list.get(self.cycle.pick)?)));
        let Some((loaded, cycle)) = cycle else {
            return Err(GraphqlError::NoOperation("cycle".into()));
        };
        let built = loaded.schema.cycle_query(cycle, self.cycle.rounds)?;
        let said = format!(
            "A query that follows {cycle} is in Repeater. It is not sent until you send it"
        );
        Ok((endpoint.entry(endpoint.request(&built)), said))
    }

    /// Write out the one selected operation, when it or the depth changed.
    fn update_preview(&mut self) {
        let one = match (&self.loaded, self.selected.ids.len()) {
            (Some(loaded), 1) => self.selected.ids.first().and_then(|&id| {
                let op = loaded.ops.get(usize::try_from(id).ok()?)?;
                Some((id, loaded, op))
            }),
            _ => None,
        };
        let Some((id, loaded, op)) = one else {
            self.preview = None;
            return;
        };
        let key = (id, self.depth);
        if self.preview.as_ref().is_some_and(|p| p.0 == key) {
            return;
        }
        self.preview = loaded
            .schema
            .build(op.kind, &op.name, self.depth)
            .ok()
            .map(|b| {
                let variables = serde_json::to_string_pretty(&b.variables)
                    .unwrap_or_else(|_| b.variables.to_string());
                let websocket =
                    (b.kind == graphql::OperationKind::Subscription).then(|| websocket_text(&b));
                (
                    key,
                    format!("{}\n\nVariables:\n{variables}", b.query),
                    websocket,
                )
            });
    }
}

/// The messages that start `built` over a WebSocket, for each protocol:
/// what to send, in order, after connecting with the subprotocol named.
fn websocket_text(built: &Built) -> String {
    graphql::WsProtocol::ALL
        .into_iter()
        .map(|protocol| {
            let [init, start] = built.websocket_messages(protocol);
            format!(
                "Sec-WebSocket-Protocol: {}\n{init}\n{start}",
                protocol.subprotocol()
            )
        })
        .collect::<Vec<_>>()
        .join("\n\n")
}

/// What a button asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Action {
    Repeater,
    Intruder,
    Scan,
    SiteMap,
    Collection,
    /// Open the selected subscription over a WebSocket of this protocol.
    Subscribe(graphql::WsProtocol),
}

const ACTIONS: [(&str, Action); 5] = [
    ("Send to Repeater", Action::Repeater),
    ("Send to Intruder", Action::Intruder),
    ("Actively scan", Action::Scan),
    ("Add to site map", Action::SiteMap),
    ("Save to API collection", Action::Collection),
];

/// Messages for tabs of other tools. The window hands them back: opening a
/// tab belongs to the caller.
pub(crate) enum TabRequest {
    Repeater(Vec<HistEntry>),
    Intruder(Vec<HistEntry>),
    /// A WebSocket Repeater session that plays a subscription: to be given
    /// a tab and connected.
    Subscription(Arc<webprobe_core::ws_repeater::WsSession>),
}

/// Do `action` with the selected operations; what needs a tab is returned.
fn run(app: &mut App, window: &Window, action: Action) -> Option<TabRequest> {
    let (endpoint, built) = match window.built() {
        Ok(b) => b,
        Err(e) => {
            feedback::toast(Level::Error, e.to_string());
            return None;
        }
    };
    if built.is_empty() {
        return None;
    }
    let count = built.len();
    let entries = || -> Vec<HistEntry> {
        built
            .iter()
            .map(|b| endpoint.entry(endpoint.request(b)))
            .collect()
    };
    match action {
        Action::Repeater | Action::Intruder => {
            if count > MAX_TABS {
                feedback::toast(
                    Level::Warn,
                    format!("Select at most {MAX_TABS} operations: each one opens a tab"),
                );
                return None;
            }
            return Some(if action == Action::Repeater {
                TabRequest::Repeater(entries())
            } else {
                TabRequest::Intruder(entries())
            });
        }
        Action::Subscribe(protocol) => {
            let url = endpoint.url();
            if !app.shared.scope.lock().in_scope_or_unscoped(&url) {
                feedback::toast(Level::Warn, GraphqlError::OutOfScope(url).to_string());
                return None;
            }
            let subscription =
                (built.iter()).find(|b| b.kind == graphql::OperationKind::Subscription)?;
            let init = match graphql::init_payload(&window.init_payload) {
                Ok(init) => init,
                Err(e) => {
                    feedback::toast(Level::Error, e.to_string());
                    return None;
                }
            };
            return Some(TabRequest::Subscription(
                webprobe_core::ws_repeater::subscription(
                    &app.shared,
                    &endpoint,
                    subscription,
                    protocol,
                    &init,
                ),
            ));
        }
        Action::Scan => {
            let url = endpoint.url();
            if !app.shared.scope.lock().in_scope_or_unscoped(&url) {
                feedback::toast(Level::Warn, GraphqlError::OutOfScope(url).to_string());
                return None;
            }
            webprobe_core::tasks::enqueue(
                &app.shared,
                "GraphQL operations",
                webprobe_core::tasks::TaskKind::Audit(entries()),
            );
            feedback::toast(
                Level::Success,
                webprobe_core::util::plurals(format!("Queued {count} operation(s) for a scan")),
            );
        }
        Action::SiteMap => {
            let added = graphql::add_to_site_map(&app.shared, &endpoint, &built);
            app.target.map_cache_len = usize::MAX;
            feedback::toast(
                Level::Success,
                webprobe_core::util::plurals(format!("Added {added} item(s) to the site map")),
            );
        }
        Action::Collection => {
            let collection = graphql::collection(&endpoint, &built);
            let name = collection.name.clone();
            let saved = webprobe_core::api_client::update(&app.shared, |section| {
                webprobe_core::api_client::add_collection(section, collection);
                Ok::<_, GraphqlError>(())
            });
            match saved {
                Ok(()) => feedback::toast(Level::Success, format!("Saved to {name}")),
                Err(e) => feedback::toast(Level::Error, format!("Not saved to {name}: {e}")),
            }
        }
    }
    None
}

fn operations_table(ui: &mut Ui, window: &mut Window, height: f32) {
    let Some(loaded) = &window.loaded else {
        return;
    };
    let columns = [
        table::Column::new("Type", 80.0),
        table::Column::new("Name", 200.0),
        table::Column::new("Arguments", 320.0),
        table::Column::new("Returns", 160.0),
    ];
    let view = window.table.view();
    let selected = &mut window.selected;
    table::table_body(
        ui,
        "graphql_operations",
        &columns,
        &loaded.order,
        &mut window.table,
        19.0,
        height,
        &mut |&id, ui| {
            let i = id as usize;
            let (Some(op), Some(args)) = (loaded.ops.get(i), loaded.args.get(i)) else {
                return;
            };
            let is_selected = selected.ids.contains(&id);
            if is_selected {
                let rect = egui::Rect::from_min_size(
                    ui.cursor().min,
                    egui::vec2(ui.available_width(), 19.0),
                );
                ui.painter().rect_filled(rect, 0.0, theme::selection_bg());
            }
            let cells = [
                (0, op.kind.keyword().to_string(), None),
                (1, op.name.clone(), None),
                (2, args.clone(), None),
                (3, op.returns.clone(), None),
            ];
            let row = ui
                .horizontal(|ui| table::cells(ui, &columns, &view, 19.0, &cells))
                .response
                .interact(egui::Sense::click());
            row.widget_info(|| {
                egui::WidgetInfo::selected(egui::accesskit::Role::Row, true, is_selected, &op.name)
            });
            if row.clicked() {
                let m = ui.input(|i| i.modifiers);
                selected.click(&loaded.order, id, m.command, m.shift);
            }
            row.context_menu(table::copy_menu);
        },
    );
}

/// The window's body; the action a button asked for.
fn body(ui: &mut Ui, app_shared: &Arc<crate::net::Shared>, w: &mut Window) -> Option<Action> {
    ui.horizontal(|ui| {
        ui.label("Endpoint");
        ui.add(egui::TextEdit::singleline(&mut w.url).desired_width(420.0));
    });
    ui.horizontal(|ui| {
        if ui
            .add_enabled(
                w.fetching.is_none(),
                egui::Button::new("Fetch introspection"),
            )
            .clicked()
        {
            w.fetch(app_shared);
        }
        if ui.button("Load schema file").clicked() {
            crate::file_chooser::open_save(ui.ctx(), CHOOSER, crate::save_dir::default_dir(), "");
        }
        if w.fetching.is_some() || w.searching.is_running() {
            ui.spinner();
        }
        if w.searching.is_running() {
            ui.label("Looking for a schema in the site map...");
        }
        ui.label("Selection depth");
        ui.add(egui::DragValue::new(&mut w.depth).range(1..=MAX_DEPTH));
    });
    if let Some(error) = &w.error {
        ui.colored_label(theme::bad(), error);
    }
    let Some(loaded) = &w.loaded else {
        ui.label(
            RichText::new("Fetch the schema from the endpoint, or load a schema file: an introspection answer (JSON) or a schema in the definition language (.graphql).")
                .color(theme::ink_dim()),
        );
        return None;
    };
    let total = loaded.ops.len();
    let mut action = None;
    ui.horizontal(|ui| {
        ui.label(webprobe_core::util::plurals(format!(
            "{total} operation(s) from {}",
            w.from
        )));
        if ui.button("Select all").clicked() {
            w.selected.ids = (0..total as u64).collect();
        }
    });
    let height = (ui.available_height() * 0.5).max(120.0);
    operations_table(ui, w, height);
    ui.horizontal(|ui| {
        for (label, a) in ACTIONS {
            if ui
                .add_enabled(!w.selected.ids.is_empty(), egui::Button::new(label))
                .clicked()
            {
                action = Some(a);
            }
        }
    });
    // The sections scroll together in a space of their own: open, they
    // would otherwise make the window taller than the screen.
    egui::ScrollArea::vertical()
        .id_salt("graphql_sections")
        .max_height(240.0)
        .auto_shrink([false, true])
        .show(ui, |ui| {
            batch_section(ui, w);
            cycles_section(ui, w);
            interest_section(ui, w);
        });
    w.update_preview();
    if let Some((_, text, websocket)) = &w.preview {
        if websocket.is_some() {
            ui.horizontal(|ui| {
                ui.label("connection_init payload");
                ui.add(
                    egui::TextEdit::singleline(&mut w.init_payload)
                        .hint_text(r#"{"Authorization": "Bearer ..."}"#)
                        .desired_width(420.0),
                )
                .on_hover_text(
                    "A JSON object sent in the connection's first message. Many servers \
                     take the token there and not from a header. Leave it empty for none. \
                     It is not saved with the project",
                );
            });
        }
        if let Some(websocket) = websocket {
            ui.horizontal_wrapped(|ui| {
                for protocol in graphql::WsProtocol::ALL {
                    if ui
                        .button(format!("Subscribe ({})", protocol.subprotocol()))
                        .on_hover_text(
                            "Open a WebSocket to the endpoint in a Repeater tab, with the \
                             endpoint's headers: the connection's first message, the \
                             subscription and the answers to pings are sent for you, and \
                             the events arrive as messages",
                        )
                        .clicked()
                    {
                        action = Some(Action::Subscribe(protocol));
                    }
                }
                if ui.button("Copy WebSocket messages").clicked() {
                    ui.ctx().copy_text(websocket.clone());
                }
                ui.label(
                    RichText::new("A subscription is sent over a WebSocket. Servers speak one of the two protocols: try the other if the first is refused.")
                        .color(theme::ink_dim()),
                );
            });
        }
        egui::ScrollArea::vertical()
            .id_salt("graphql_preview")
            .show(ui, |ui| {
                ui.add(
                    egui::TextEdit::multiline(&mut text.as_str())
                        .code_editor()
                        .desired_width(f32::INFINITY),
                );
            });
    }
    action
}

/// The alias batch of the one selected operation: which argument takes the
/// values, the values, and how many copies at most. The button builds the
/// request in a Repeater tab; sending it is the user's press there.
fn batch_section(ui: &mut Ui, w: &mut Window) {
    let Some(op) = w.batchable() else {
        return;
    };
    let args: Vec<String> = op.args.iter().map(|a| a.name.clone()).collect();
    let name = op.name.clone();
    if !args.contains(&w.batch.argument) {
        w.batch.argument = args[0].clone();
    }
    egui::CollapsingHeader::new("Alias batch")
        .id_salt("graphql_alias_batch")
        .show(ui, |ui| {
            ui.label(
                RichText::new(format!(
                    "One request that holds {name} once for each value, under aliases: \
                     a rate limit that counts requests sees one. It is built in Repeater \
                     and sent only when you send it there."
                ))
                .color(theme::ink_dim()),
            );
            ui.horizontal(|ui| {
                ui.label("Argument");
                egui::ComboBox::from_id_salt("graphql_batch_argument")
                    .selected_text(w.batch.argument.as_str())
                    .show_ui(ui, |ui| {
                        for arg in &args {
                            ui.selectable_value(&mut w.batch.argument, arg.clone(), arg);
                        }
                    });
                ui.label("Copies at most");
                ui.add(
                    egui::DragValue::new(&mut w.batch.limit)
                        .range(1..=graphql::attacks::MAX_ALIASES),
                );
                let given = w.batch.values.lines().filter(|l| !l.is_empty()).count();
                ui.label(webprobe_core::util::plurals(format!(
                    "{given} value(s) given"
                )));
            });
            ui.add(
                egui::TextEdit::multiline(&mut w.batch.values)
                    .hint_text("One value on each line")
                    .desired_rows(3)
                    .desired_width(f32::INFINITY),
            );
            if ui
                .add_enabled(
                    !w.batch.values.trim().is_empty(),
                    egui::Button::new("Build in Repeater"),
                )
                .clicked()
            {
                w.batch.asked = true;
            }
        });
}

/// The cycles among the schema's types, for reading.
fn cycles_section(ui: &mut Ui, w: &mut Window) {
    let Some(loaded) = &w.loaded else {
        return;
    };
    let form = &mut w.cycle;
    let (cycles, more) = &loaded.cycles;
    if cycles.is_empty() {
        return;
    }
    let title = if *more {
        format!("Type cycles ({} shown, there are more)", cycles.len())
    } else {
        format!("Type cycles ({})", cycles.len())
    };
    egui::CollapsingHeader::new(title)
        .id_salt("graphql_cycles")
        .show(ui, |ui| {
            ui.label(
                RichText::new(
                    "Fields that lead from a type back to itself. A query can follow one \
                     as deep as the server lets it.",
                )
                .color(theme::ink_dim()),
            );
            egui::ScrollArea::vertical()
                .id_salt("graphql_cycles_list")
                .max_height(120.0)
                .show(ui, |ui| {
                    let text = cycles.join("\n");
                    ui.add(
                        egui::TextEdit::multiline(&mut text.as_str())
                            .code_editor()
                            .desired_width(f32::INFINITY),
                    );
                });
            // A query that follows one of them, for Repeater.
            form.pick = form.pick.min(cycles.len() - 1);
            ui.horizontal(|ui| {
                ui.label("Follow");
                egui::ComboBox::from_id_salt("graphql_cycle_pick")
                    .width(320.0)
                    .selected_text(cycles[form.pick].as_str())
                    .show_ui(ui, |ui| {
                        for (i, cycle) in cycles.iter().enumerate() {
                            ui.selectable_value(&mut form.pick, i, cycle);
                        }
                    });
                ui.label("times round");
                ui.add(egui::DragValue::new(&mut form.rounds).range(1..=100));
                if ui
                    .button("Build in Repeater")
                    .on_hover_text(
                        "A query that goes round this cycle that many times. Its answer grows \
                         with every round, and a server without a depth limit can be slowed \
                         down by it. It is built, not sent.",
                    )
                    .clicked()
                {
                    form.asked = true;
                }
            });
        });
}

/// The names of the schema that point at something worth a look.
fn interest_section(ui: &mut Ui, w: &Window) {
    let Some(loaded) = &w.loaded else {
        return;
    };
    let (text, count, more) = &loaded.interest;
    if *count == 0 {
        return;
    }
    let title = if *more {
        format!("Names worth a look ({count} shown, there are more)")
    } else {
        format!("Names worth a look ({count})")
    };
    egui::CollapsingHeader::new(title)
        .id_salt("graphql_interest")
        .show(ui, |ui| {
            ui.label(
                RichText::new(
                    "Types, fields and arguments whose names point at credentials, tokens, \
                     roles, personal data, files, addresses, debug switches or deletes. \
                     Found by name only: nothing was sent.",
                )
                .color(theme::ink_dim()),
            );
            egui::ScrollArea::vertical()
                .id_salt("graphql_interest_list")
                .max_height(160.0)
                .show(ui, |ui| {
                    ui.add(
                        egui::TextEdit::multiline(&mut text.as_str())
                            .code_editor()
                            .desired_width(f32::INFINITY),
                    );
                });
        });
}

/// Draw the window while it is open. Called once a frame.
pub(crate) fn window(app: &mut App, ctx: &egui::Context) -> Option<TabRequest> {
    let mut w = app.eng.graphql.open.take()?;
    w.poll(ctx);
    let mut open = true;
    let mut action = None;
    crate::dialog::window("GraphQL operations")
        .id(egui::Id::unique("graphql_operations"))
        .default_pos(theme::window_pos(ctx))
        .default_size([820.0, 620.0])
        .show_dialog(ctx, &mut open, |ui| {
            action = body(ui, &app.shared, &mut w);
        });
    if let crate::file_chooser::SaveChoice::Picked(path) =
        crate::file_chooser::show_open(ctx, CHOOSER)
    {
        match webprobe_core::util::read_text_file_capped(&path, SCHEMA_MAX_BYTES) {
            Ok(text) => w.load(Schema::from_document(text.as_bytes()), "the file"),
            Err(e) => w.error = Some(format!("Could not read {}: {e}", path.display())),
        }
    }
    let mut send = action.and_then(|a| run(app, &w, a));
    if std::mem::take(&mut w.batch.asked) {
        match w.alias_batch() {
            Ok((entry, said)) => {
                feedback::toast(Level::Success, said);
                send = Some(TabRequest::Repeater(vec![entry]));
            }
            Err(e) => feedback::toast(Level::Error, e.to_string()),
        }
    }
    if std::mem::take(&mut w.cycle.asked) {
        match w.cycle_query() {
            Ok((entry, said)) => {
                feedback::toast(Level::Success, said);
                send = Some(TabRequest::Repeater(vec![entry]));
            }
            Err(e) => feedback::toast(Level::Error, e.to_string()),
        }
    }
    if open {
        app.eng.graphql.open = Some(w);
    }
    send
}

#[cfg(test)]
mod tests {
    use super::*;

    const ANSWER: &str = r#"{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"kind":"OBJECT","name":"Query","fields":[{"name":"user","args":[{"name":"id","type":{"kind":"NON_NULL","ofType":{"kind":"SCALAR","name":"ID"}}}],"type":{"kind":"SCALAR","name":"String"}}]}]}}}"#;

    fn entry() -> HistEntry {
        HistEntry {
            host: "api.test".into(),
            port: 443,
            https: true,
            path: "/graphql".into(),
            req_raw: b"POST /graphql HTTP/1.1\r\nHost: api.test\r\nX-Session: abc\r\n\r\n"
                .to_vec()
                .into(),
            resp_raw: Some(
                format!("HTTP/1.1 200 OK\r\n\r\n{ANSWER}")
                    .into_bytes()
                    .into(),
            ),
            ..Default::default()
        }
    }

    #[test]
    fn an_introspection_answer_lists_its_operations_with_their_arguments() {
        let mut state = State::default();
        state.open_for(Some(&entry()), "");
        let w = state.open.as_ref().unwrap();
        let loaded = w.loaded.as_ref().unwrap();
        assert_eq!(w.url, "https://api.test/graphql");
        assert_eq!(loaded.ops[0].name, "user");
        assert_eq!(loaded.args[0], "id: ID!");
    }

    /// #1875: the branch's messages are read on a worker, and the window
    /// takes the introspection answer among them.
    #[test]
    fn a_branch_opens_on_its_introspection_answer() {
        let shared = Shared::in_memory();
        for (id, path, answer) in [
            (1, "/graphql", false),
            (2, "/graphql", true),
            (3, "/other", true),
        ] {
            shared.history.push(HistEntry {
                id,
                path: path.into(),
                resp_raw: if answer { entry().resp_raw } else { None },
                ..entry()
            });
        }
        let mut state = State::default();
        state.open_for_branch(&shared, "https://api.test", "/graphql");
        let w = state.open.as_mut().unwrap();
        crate::background_job::tests::wait_for(|| {
            w.take_found();
            (!w.searching.is_running()).then_some(())
        });
        assert_eq!(w.from, "the response");
        assert!(w.loaded.is_some() && w.captured.is_some());
        assert_eq!(w.url, "https://api.test/graphql");
    }

    #[test]
    fn captured_headers_are_not_sent_to_another_server() {
        let mut state = State::default();
        state.open_for(Some(&entry()), "");
        let w = state.open.as_mut().unwrap();
        let session = |e: Endpoint| e.headers.iter().any(|h| h.0 == "X-Session");
        w.url = "https://api.test/v2/graphql".into();
        assert!(session(w.endpoint().unwrap()));
        w.url = "https://other.test/graphql".into();
        assert!(!session(w.endpoint().unwrap()));
    }

    #[test]
    fn a_schema_file_lists_its_subscription_with_the_websocket_messages() {
        let schema = Schema::from_document(
            b"type Query { v: String } type Subscription { ticks(every: Int!): Int }",
        );
        let mut state = State::default();
        state.open_for(None, "https://api.test/graphql");
        let w = state.open.as_mut().unwrap();
        w.load(schema, "the file");
        let loaded = w.loaded.as_ref().unwrap();
        assert_eq!(loaded.ops.len(), 2);
        assert_eq!(loaded.ops[1].kind.keyword(), "subscription");
        w.selected.ids = [1].into_iter().collect();
        w.update_preview();
        let (_, text, websocket) = w.preview.as_ref().unwrap();
        assert!(
            text.starts_with("subscription ticks($every: Int!) {"),
            "{text}"
        );
        let websocket = websocket.as_deref().unwrap();
        assert!(websocket.starts_with("Sec-WebSocket-Protocol: graphql-transport-ws\n"));
        assert!(
            websocket.contains(r#""type":"subscribe""#) && websocket.contains(r#""type":"start""#)
        );
        // A query has none.
        w.selected.ids = [0].into_iter().collect();
        w.update_preview();
        assert!(w.preview.as_ref().unwrap().2.is_none());
    }

    /// #1752: the alias batch of the selected operation becomes one request
    /// for Repeater, within the limit of the form; nothing is sent. The
    /// schema's cycles are listed when it is loaded.
    #[test]
    fn an_alias_batch_is_built_for_repeater_and_cycles_are_listed() {
        let schema = Schema::from_document(
            b"type Query { me: User } \
              type Mutation { login(user: String!, password: String!): Session } \
              type Subscription { ticks(every: Int!): Int } \
              type Session { token: String user: User } \
              type User { name: String friends: [User] }",
        );
        let mut state = State::default();
        state.open_for(None, "https://api.test/graphql");
        let w = state.open.as_mut().unwrap();
        w.load(schema, "the file");
        let loaded = w.loaded.as_ref().unwrap();
        assert_eq!(
            loaded.cycles,
            (vec!["User.friends > User".to_string()], false)
        );
        let at = |name: &str| loaded.ops.iter().position(|o| o.name == name).unwrap() as u64;
        let (me, login, ticks) = (at("me"), at("login"), at("ticks"));

        // A query without arguments, a subscription, and two operations at
        // once have no batch.
        for ids in [vec![me], vec![ticks], vec![me, login], vec![]] {
            w.selected.ids = ids.into_iter().collect();
            assert!(w.batchable().is_none());
            assert!(w.alias_batch().is_err());
        }
        w.selected.ids = [login].into_iter().collect();
        assert_eq!(w.batchable().map(|o| o.name.as_str()), Some("login"));
        assert_eq!(w.batch.limit, 10, "small unless the user raises it");
        w.batch.argument = "password".into();
        w.batch.values = (0..12).map(|n| format!("pw{n}\n")).collect::<String>() + "\n";
        let (entry, said) = w.alias_batch().unwrap();
        assert!(said.starts_with("10 copies of login"), "{said}");
        assert!(said.contains("2 more values are left out"), "{said}");
        assert_eq!(
            (entry.host.as_str(), entry.port, entry.https),
            ("api.test", 443, true)
        );
        let request = String::from_utf8_lossy(&entry.req_raw).into_owned();
        assert!(
            request.starts_with("POST /graphql HTTP/1.1\r\n"),
            "{request}"
        );
        assert_eq!(
            request
                .matches(": login(user: $user, password: $password_")
                .count(),
            10
        );
        assert!(request.contains(r#""password_10":"pw9""#), "{request}");
        assert!(!request.contains("pw10"), "{request}");
        w.batch.limit = 12;
        let (_, said) = w.alias_batch().unwrap();
        assert_eq!(said, "12 copies of login in one request, in Repeater");
        // An argument the operation does not have is said, not guessed.
        w.batch.argument = "pin".into();
        let refused = w.alias_batch().map(|_| ()).unwrap_err();
        assert!(refused.to_string().contains("no argument pin"), "{refused}");
        // The window draws with the form and the cycle list in it, and the
        // form takes the operation's first argument back.
        let ctx = egui::Context::default();
        let shared = crate::net::Shared::in_memory();
        crate::dialog::testing::frame(&ctx, vec![], |ui| {
            body(ui, &shared, w);
        });
        assert_eq!(w.batch.argument, "user");
        assert!(!w.batch.asked);
    }

    /// #1752: "Subscribe" opens the selected subscription in a WebSocket
    /// Repeater tab, connected to the endpoint, with the connection's first
    /// message sent. The server is this test's own, on 127.0.0.1.
    /// #1752 (InQL): a query that follows a listed cycle is built for
    /// Repeater and not sent, and the names worth a look are listed.
    #[test]
    fn a_cycle_query_is_built_for_repeater_and_names_worth_a_look_are_listed() {
        let schema = Schema::from_document(
            b"type Query { me: User } \
              type Mutation { resetPassword(token: String!): Boolean } \
              type User { name: String friends: [User] apiKey: String }",
        );
        let mut state = State::default();
        state.open_for(None, "https://api.test/graphql");
        let w = state.open.as_mut().unwrap();
        w.load(schema, "the file");
        assert_eq!(
            w.cycle.rounds, 5,
            "a few rounds unless the user asks for more"
        );
        assert!(!w.cycle.asked);
        w.cycle.rounds = 2;
        let (entry, said) = w.cycle_query().unwrap();
        assert!(
            said.contains("User.friends > User") && said.contains("not sent"),
            "{said}"
        );
        assert_eq!(
            (entry.host.as_str(), entry.port, entry.https),
            ("api.test", 443, true)
        );
        let request = String::from_utf8_lossy(&entry.req_raw).into_owned();
        let body = &request[request.find("\r\n\r\n").unwrap() + 4..];
        let sent: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(
            sent["query"]
                .as_str()
                .unwrap()
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" "),
            "query User_cycle { me { friends { friends { __typename } } } }"
        );
        // A cycle that is not there is refused, not guessed.
        w.cycle.pick = 7;
        assert!(w.cycle_query().is_err());
        let loaded = w.loaded.as_ref().unwrap();
        assert_eq!(
            loaded.interest,
            (
                "Credentials\n  Mutation.resetPassword\n\nTokens and keys\n  Mutation.resetPassword(token)\n  User.apiKey\n"
                    .to_string(),
                3,
                false
            )
        );
        // A schema without either shows neither.
        w.load(Schema::from_document(b"type Query { n: Int }"), "the file");
        let loaded = w.loaded.as_ref().unwrap();
        assert!(loaded.cycle_list.is_empty() && loaded.interest.1 == 0);
        assert!(w.cycle_query().is_err());
    }

    #[test]
    fn subscribe_opens_a_websocket_tab_that_starts_the_subscription() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (seen, got) = std::sync::mpsc::channel::<(String, String)>();
        std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(std::time::Duration::from_secs(10)))
                .unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let head_end = loop {
                if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break at + 4;
                }
                let n = s.read(&mut chunk).unwrap();
                assert!(n > 0, "the client hung up");
                buf.extend_from_slice(&chunk[..n]);
            };
            s.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
                .unwrap();
            let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
            let mut frames = buf[head_end..].to_vec();
            let first = loop {
                if let Some((_, payload, _)) = crate::net::ws_parse_frame(&frames) {
                    break String::from_utf8_lossy(&payload).into_owned();
                }
                let n = s.read(&mut chunk).unwrap();
                assert!(n > 0, "the client hung up");
                frames.extend_from_slice(&chunk[..n]);
            };
            seen.send((head, first)).unwrap();
            // Held open until the test is over.
            let _ = s.read(&mut chunk);
        });

        let mut app = App::new(crate::net::Shared::in_memory());
        let schema = Schema::from_document(
            b"type Query { v: String } type Subscription { ticks(every: Int!): Int }",
        );
        app.eng
            .graphql
            .open_for(None, &format!("http://127.0.0.1:{port}/graphql"));
        let mut w = app.eng.graphql.open.take().unwrap();
        w.load(schema, "the file");
        w.selected.ids = [1].into_iter().collect();
        // A payload that is not a JSON object opens nothing.
        w.init_payload = "Bearer t0k".into();
        assert!(
            run(
                &mut app,
                &w,
                Action::Subscribe(graphql::WsProtocol::TransportWs)
            )
            .is_none()
        );
        assert!(webprobe_core::ws_repeater::sessions(&app.shared).is_empty());
        w.init_payload = r#"{"Authorization": "Bearer t0k"}"#.into();
        let request = run(
            &mut app,
            &w,
            Action::Subscribe(graphql::WsProtocol::TransportWs),
        );
        let Some(TabRequest::Subscription(session)) = request else {
            panic!("no subscription session");
        };
        crate::repeater_ops::open_subscription_tab(&mut app, session.clone());
        {
            let tabs = app.shared.repeaters.lock();
            assert_eq!(tabs.last().unwrap().ws, Some(session.id));
            assert_eq!(app.repeater.sel, tabs.len() - 1);
        }

        let (head, first) = got
            .recv_timeout(std::time::Duration::from_secs(10))
            .unwrap();
        assert!(head.starts_with("GET /graphql HTTP/1.1\r\n"), "{head}");
        assert!(
            head.contains("Sec-WebSocket-Protocol: graphql-transport-ws\r\n"),
            "{head}"
        );
        assert!(first.contains(r#""type":"connection_init""#), "{first}");
        assert!(
            first.contains(r#""payload":{"Authorization":"Bearer t0k"}"#),
            "{first}"
        );
        webprobe_core::ws_repeater::close(&session);

        // A query is not a subscription: nothing to open.
        w.selected.ids = [0].into_iter().collect();
        assert!(
            run(
                &mut app,
                &w,
                Action::Subscribe(graphql::WsProtocol::TransportWs)
            )
            .is_none()
        );
    }
}
