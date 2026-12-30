//! The Extensions tab: installed extensions, the BApp store, the extension's own UI, custom scan checks and Bambda checks.

use crate::dialog::WindowExt as _;
use eframe::egui::{self, RichText, Ui};

use crate::App;
use crate::theme;
use webprobe_core::bcheck_library::LibraryEntry;

/// F-21: the "may this extension use WebProbe AI?" queue. The engine's
/// consent hook (installed in `main`) pushes one entry and blocks the
/// extension's call until the frame loop answers; consent is per extension
/// per session and is never persisted. An app that exits with a question
/// open answers it Deny: the dropped receiver makes the hook return false.
/// One unanswered question: the extension's id and its answer channel.
pub type AiConsentQueue = std::sync::Arc<
    std::sync::Mutex<std::collections::VecDeque<(String, std::sync::mpsc::Sender<bool>)>>,
>;

#[derive(Default)]
pub struct AiConsent {
    pub pending: AiConsentQueue,
}

impl AiConsent {
    /// The engine's consent question: enqueue, wake the UI, wait for the
    /// answer. `wake` repaints the window (`Shared::wake` in the app).
    pub fn hook(
        &self,
        wake: impl Fn() + Send + Sync + 'static,
    ) -> webprobe_core::ext_ai::ConsentHook {
        let pending = std::sync::Arc::clone(&self.pending);
        Box::new(move |ext| {
            let (tx, rx) = std::sync::mpsc::channel();
            pending.lock().unwrap().push_back((ext.to_string(), tx));
            wake();
            rx.recv().unwrap_or(false)
        })
    }
}

/// The oldest unanswered AI consent question, as a modal over whichever
/// tab is shown (called from the frame loop).
pub fn show_ai_consent(app: &mut App, ctx: &egui::Context) {
    let ext = {
        let p = app.ext.ai_consent.pending.lock().unwrap();
        match p.front() {
            Some((e, _)) => e.clone(),
            None => return,
        }
    };
    let mut answer = None;
    let mut open = true;
    crate::dialog::window("WebProbe AI")
        .default_pos(theme::window_pos(ctx))
        .resizable(false)
        .show_dialog(ctx, &mut open, |ui| {
            ui.label(format!("The extension \"{ext}\" wants to use WebProbe AI."));
            ui.label("The prompt content it sends goes to the configured AI endpoint.");
            ui.label("Allow it for this session?");
            ui.horizontal(|ui| {
                if ui.button("Allow").clicked() {
                    answer = Some(true);
                }
                if ui.button("Deny").clicked() {
                    answer = Some(false);
                }
            });
        });
    // Escape or the close button: not allowed, the answer that sends nothing.
    if !open {
        answer = answer.or(Some(false));
    }
    if let Some(allow) = answer {
        let q = app.ext.ai_consent.pending.lock().unwrap().pop_front();
        if let Some((_, tx)) = q {
            let _ = tx.send(allow);
        }
    }
}

/// The question whether Java may be downloaded, while it is unanswered
/// (#1753). What needs Java waits for the answer on its own thread. An app
/// that exits with the question open answers no ([`JavaAsk::close`]).
#[derive(Default)]
pub struct JavaAsk {
    pub pending: std::sync::Arc<std::sync::Mutex<Option<std::sync::mpsc::Sender<bool>>>>,
}

impl JavaAsk {
    /// The question as the core asks it: show it, wake the window, wait.
    pub fn hook(&self, wake: impl Fn() + Send + Sync + 'static) -> webprobe_core::jdk::AskHook {
        let pending = std::sync::Arc::clone(&self.pending);
        Box::new(move |_pin| {
            let (tx, rx) = std::sync::mpsc::channel();
            *pending.lock().unwrap() = Some(tx);
            wake();
            rx.recv().unwrap_or(false)
        })
    }

    /// Answer an open question with no: the window is closing.
    pub fn close(&self) {
        self.pending.lock().unwrap().take();
    }
}

/// The open Java question, over whichever tab is shown (called from the
/// frame loop).
pub fn show_java_ask(app: &mut App, ctx: &egui::Context) {
    if app.ext.java_ask.pending.lock().unwrap().is_none() {
        return;
    }
    let mut answer = None;
    let mut open = true;
    crate::dialog::window("Java needed")
        .default_pos(theme::window_pos(ctx))
        .resizable(false)
        .show_dialog(ctx, &mut open, |ui| {
            ui.label("An extension, a Bambda or a script rule needs Java, and none that can run it was found on this computer.");
            let size = webprobe_core::jdk::pin().map_or(200, |pin| pin.size / 1_000_000);
            ui.label(format!(
                "WebProbe can download Java 21 (Eclipse Temurin, {size} MB) from Adoptium's releases on GitHub."
            ));
            ui.label("It checks the file against a pinned SHA-256 and keeps Java in its own data directory.");
            ui.horizontal(|ui| {
                if ui.button("Download Java").clicked() {
                    answer = Some(true);
                }
                if ui
                    .button("Not now")
                    .on_hover_text("Later: Extensions > Extensions settings")
                    .clicked()
                {
                    answer = Some(false);
                }
            });
        });
    // Escape or the close button: nothing is downloaded.
    if !open {
        answer = answer.or(Some(false));
    }
    let Some(yes) = answer else { return };
    if let Some(tx) = app.ext.java_ask.pending.lock().unwrap().take() {
        let _ = tx.send(yes);
    }
    if yes {
        app.shared
            .log("Extensions: downloading Java (Eclipse Temurin 21)");
        crate::feedback::toast(
            crate::feedback::Level::Info,
            "Downloading Java. What needed it goes on when it is there.",
        );
    }
}

pub fn extensions(app: &mut App, ui: &mut Ui) {
    // Burp's Extensions (live 52685): Installed | BApp Store | APIs | Custom
    // scan checks | Bambda library | Extensions settings. Installed shows the
    // system-impact bar, the extension table with Add / Remove / Up / Down,
    // and Details / Output / Errors for the selection.
    if let Some(v) = crate::msgpane::sub_tabs(
        ui,
        &[
            "Installed",
            "BApp Store",
            "APIs",
            "Custom scan checks",
            "Bambda library",
            "\u{E270} Extensions settings",
        ],
        app.ext.sub,
    ) {
        app.ext.sub = v;
    }
    ui.add_space(6.0);
    match app.ext.sub {
        0 => {
            extensions_installed(app, ui);
        }
        1 => bapp_store(app, ui),
        2 => {
            ui.label(
                RichText::new("APIs")
                    .strong()
                    .size(14.0)
                    .color(theme::ink()),
            );
            ui.label(RichText::new("WebProbe extension API v1: any program speaking JSON lines on stdin/stdout can edit or drop requests and responses, report issues of its own declared types and show a tab (docs/extensions.md; example: extensions/examples/marker_reflection.py). Montoya API: Java extensions run against Burp's own Montoya classes through the sidecar JVM (initialize, logging, request/response continue-or-drop). Rust extensions implement ProxyHooks in-process.").size(12.5).color(theme::ink_dim()));
            ui.add_space(8.0);
            crate::ext_downloads::buttons(ui);
            api_doc_links(ui);
        }
        3 => bcheck_checks(app, ui),
        4 => crate::bambda_ui::show(app, ui),
        _ => {
            ui.label(
                RichText::new("Extensions settings")
                    .strong()
                    .size(14.0)
                    .color(theme::ink()),
            );
            let jar = match webprobe_core::paths::montoya_jar() {
                Ok(p) => format!("sidecar JVM against {}", p.display()),
                Err(missing) => missing.to_string(),
            };
            ui.label(
                RichText::new(format!("Montoya API for extensions: {jar}"))
                    .size(12.5)
                    .color(theme::ink_dim()),
            );
            ui.add_space(8.0);
            extension_settings(app, ui);
        }
    }
}

/// #1009: Burp's Java extension settings, saved per user. Changes apply to
/// the next start (startup reload) and the next extension load (library
/// folder).
fn extension_settings(app: &mut App, ui: &mut Ui) {
    let id = egui::Id::unique("ext_settings");
    let before: webprobe_core::ext_store::ExtSettings = ui
        .data_mut(|d| d.get_temp(id))
        .unwrap_or_else(webprobe_core::ext_store::load_ext_settings);
    let mut s = before.clone();
    ui.checkbox(
        &mut s.reload_on_startup,
        "Automatically reload extensions on startup",
    )
    .on_hover_text("Off: the installed extensions are listed at start but not loaded.");
    ui.add_enabled(
        s.reload_on_startup,
        egui::Checkbox::new(
            &mut s.update_bapps_on_startup,
            "Automatically update installed BApps on startup",
        ),
    )
    .on_hover_text("Asks the BApp Store (portswigger.net) at each start, and installs the newer version of each BApp you have. If one does not load, the installed version stays. The event log says what was done.");
    ui.checkbox(
        &mut s.hide_reload_dialog,
        "Hide the load dialog when an extension loads successfully",
    );
    ui.add_space(6.0);
    ui.label(RichText::new("Java environment").strong().size(13.0));
    java_runtime_row(app, ui);
    ui.horizontal(|ui| {
        ui.label(RichText::new("Folder for loading library JAR files (optional)").size(12.5));
        ui.add(egui::TextEdit::singleline(&mut s.java_library_dir).desired_width(320.0));
    });
    if !s.java_library_dir.trim().is_empty() {
        let id = egui::Id::unique(("library_jars", &s.java_library_dir));
        let jars = crate::disk_view::look(ui.ctx(), id, || s.library_jars().len());
        ui.label(
            RichText::new(webprobe_core::util::plurals(format!(
                "{jars} jar(s) in the folder go on every Java extension's class path."
            )))
            .size(12.0)
            .color(theme::ink_dim()),
        );
    }
    ui.add_space(6.0);
    ui.label(RichText::new("Python environment").strong().size(13.0));
    ui.horizontal(|ui| {
        ui.label(RichText::new("Location of Jython standalone JAR file").size(12.5));
        ui.add(
            egui::TextEdit::singleline(&mut s.jython_jar)
                .hint_text("/path/to/jython-standalone-2.7.4.jar")
                .desired_width(320.0),
        );
    });
    ui.horizontal(|ui| {
        ui.label(RichText::new("Folder for loading modules (optional)").size(12.5));
        ui.add(egui::TextEdit::singleline(&mut s.python_modules_dir).desired_width(320.0));
    });
    ui.label(
        RichText::new("Python (.py) extensions use the legacy Extender API and run in the Jython JAR you choose; WebProbe does not include or download Jython.")
            .size(12.0)
            .color(theme::ink_dim()),
    );
    ui.add_space(6.0);
    ui.label(RichText::new("Ruby environment").strong().size(13.0));
    ui.horizontal(|ui| {
        ui.label(RichText::new("Location of JRuby JAR file").size(12.5));
        ui.add(
            egui::TextEdit::singleline(&mut s.jruby_jar)
                .hint_text("/path/to/jruby-complete-10.1.3.1.jar")
                .desired_width(320.0),
        );
    });
    ui.label(
        RichText::new("Ruby (.rb) extensions use the legacy Extender API and run in the complete JRuby JAR you choose; WebProbe does not include or download JRuby.")
            .size(12.0)
            .color(theme::ink_dim()),
    );
    if s != before
        && let Err(e) = webprobe_core::ext_store::save_ext_settings(&s)
    {
        crate::feedback::toast(
            crate::feedback::Level::Error,
            format!("Could not save the extension settings: {e}"),
        );
    }
    ui.data_mut(|d| d.insert_temp(id, s));
}

/// Which Java extensions, Bambdas and script rules run on, and, when there
/// is none, the button that downloads one. Nothing is downloaded without a yes.
fn java_runtime_row(app: &mut App, ui: &mut Ui) {
    let found = webprobe_core::jdk::in_use_recent();
    let downloading = webprobe_core::jdk::downloading();
    ui.horizontal(|ui| {
        ui.label(RichText::new("Java runtime").size(12.5));
        if let Some((java, source)) = found {
            ui.label(
                RichText::new(format!("{} ({})", java.display(), source.label()))
                    .size(12.5)
                    .color(theme::ink_dim()),
            );
        } else if downloading {
            ui.spinner();
            ui.label(
                RichText::new("Downloading and unpacking Java (Temurin 21)...")
                    .size(12.5)
                    .color(theme::ink_dim()),
            );
        } else {
            ui.label(
                RichText::new("not found")
                    .size(12.5)
                    .color(theme::ink_dim()),
            );
            if webprobe_core::jdk::pin().is_some()
                && ui
                    .button("Download Java (Temurin 21, about 200 MB)")
                    .on_hover_text(
                        "From Adoptium's releases on GitHub, checked against a pinned SHA-256, into WebProbe's data directory",
                    )
                    .clicked()
            {
                download_java(app);
            }
        }
    });
}

/// Download the pinned JDK on a worker thread; the event log and a toast
/// report the outcome.
fn download_java(app: &mut App) {
    let Some(pin) = webprobe_core::jdk::pin() else {
        return;
    };
    let shared = std::sync::Arc::clone(&app.shared);
    webprobe_core::util::spawn_contained("jdk_download", move || {
        shared.log(&format!(
            "Extensions: downloading Java (Eclipse Temurin {}) from {}",
            pin.version, pin.url
        ));
        match webprobe_core::jdk::ensure() {
            Ok(java) => {
                shared.log(&format!(
                    "Extensions: Java downloaded to {} (SHA-256 {})",
                    java.display(),
                    pin.sha256
                ));
                crate::feedback::toast(
                    crate::feedback::Level::Success,
                    "Java downloaded. Reload any extension that did not load.",
                );
            }
            Err(e) => {
                shared.log(&format!("Extensions: Java download failed: {e}"));
                crate::feedback::toast(
                    crate::feedback::Level::Error,
                    format!("Could not download Java: {e}"),
                );
            }
        }
        shared.wake();
    });
}

/// The public Montoya API javadoc (#1006).
pub(crate) const MONTOYA_JAVADOC_URL: &str =
    "https://portswigger.github.io/burp-extensions-montoya-api/javadoc/";
/// The public BApp Store page, for downloading a BApp by hand (#1005).
pub(crate) const BAPP_STORE_URL: &str = "https://portswigger.net/bappstore";
/// WebProbe's own extension API guide, built in so it reads offline (#1006).
const EXTENSION_API_GUIDE: &str = include_str!("../docs/extensions.md");

/// Extensions > APIs: where the full API documentation is (#1006): the
/// public Montoya javadoc, and WebProbe's own guide shown in place. No
/// source browser.
fn api_doc_links(ui: &mut Ui) {
    ui.add_space(8.0);
    ui.hyperlink_to(
        "Montoya API reference (javadoc, opens in your browser)",
        MONTOYA_JAVADOC_URL,
    );
    egui::CollapsingHeader::new("WebProbe extension API guide")
        .id_salt("ext_api_guide")
        .show(ui, |ui| {
            egui::ScrollArea::vertical()
                .max_height(420.0)
                .show(ui, |ui| {
                    ui.label(
                        RichText::new(EXTENSION_API_GUIDE)
                            .monospace()
                            .size(12.0)
                            .color(theme::ink_dim()),
                    );
                });
        });
}

/// What the BApp Store tab knows: the store's list, where it came from, and
/// what is being fetched or installed. Shared with the background threads.
#[derive(Default)]
pub struct StoreState {
    pub list: Vec<webprobe_core::bapp_store::Bapp>,
    /// When the list was fetched (or written, for a list from the cache).
    pub fetched: Option<std::time::SystemTime>,
    /// The list is the one kept from an earlier fetch.
    pub from_cache: bool,
    pub fetching: bool,
    /// The last fetch failed, and why.
    pub error: Option<String>,
    /// Uuids being downloaded or loaded.
    pub installing: std::collections::HashSet<String>,
    /// The tab has been opened this session (the first open fetches).
    pub opened: bool,
    /// Bumped when `list` changes, for the table's row cache.
    pub version: u64,
}

/// Fetch the store's list in the background into `store`.
fn fetch_store(app: &App) {
    fetch_store_with(app, false);
}

/// [`fetch_store`]; `cached_first` (the tab's first open) also shows the
/// list kept on disk while the store is asked, read on the fetch thread,
/// not in the frame (#1679).
fn fetch_store_with(app: &App, cached_first: bool) {
    let store = std::sync::Arc::clone(&app.ext.store);
    {
        let mut s = store.lock().unwrap_or_else(|p| p.into_inner());
        if s.fetching {
            return;
        }
        s.fetching = true;
        s.error = None;
    }
    let shared = std::sync::Arc::clone(&app.shared);
    webprobe_core::util::spawn_contained("bapp_store_fetch", move || {
        if cached_first && let Some((list, when)) = webprobe_core::bapp_store::load_cached() {
            let mut s = store.lock().unwrap_or_else(|p| p.into_inner());
            if s.list.is_empty() {
                s.list = list;
                s.fetched = Some(when);
                s.from_cache = true;
                s.version += 1;
            }
            drop(s);
            shared.wake();
        }
        let result = webprobe_core::bapp_store::fetch(&shared);
        let mut s = store.lock().unwrap_or_else(|p| p.into_inner());
        s.fetching = false;
        match result {
            Ok(list) => {
                s.list = list;
                s.fetched = Some(std::time::SystemTime::now());
                s.from_cache = false;
                s.version += 1;
            }
            Err(e) => s.error = Some(e.0),
        }
        drop(s);
        shared.wake();
    });
}

/// "21 Dec 2026" for milliseconds since 1970.
fn store_date(ms: u64) -> String {
    const M: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    match time::OffsetDateTime::from_unix_timestamp((ms / 1000) as i64) {
        Ok(t) if ms > 0 => format!("{} {} {}", t.day(), M[t.month() as usize - 1], t.year()),
        _ => "-".into(),
    }
}

/// Extensions > BApp Store: PortSwigger's store, as in Burp. The list is
/// fetched when the tab is first opened (and on Refresh), searchable and
/// sortable; the selected BApp's details and Install sit below. Install
/// downloads the bundle and loads it, and it joins the saved extension list.
/// Every step is in the event log. The extensions shipped with this
/// installation follow, folded.
fn bapp_store(app: &mut App, ui: &mut Ui) {
    use crate::table;
    use webprobe_core::bapp_store::{self, Bapp, Standing};
    let (open_first, fetching, error, fetched, from_cache, version) = {
        let mut s = app.ext.store.lock().unwrap_or_else(|p| p.into_inner());
        let first = !s.opened;
        if first {
            s.opened = true;
        }
        (
            first,
            s.fetching,
            s.error.clone(),
            s.fetched,
            s.from_cache,
            s.version,
        )
    };
    if open_first {
        fetch_store_with(app, true);
    }
    ui.label(
        RichText::new("BApp Store")
            .strong()
            .size(14.0)
            .color(theme::ink()),
    );
    ui.label(RichText::new("Extensions from PortSwigger's BApp Store. Install downloads the BApp, loads it, and keeps it in your extension list (Extensions > Installed).").size(12.5).color(theme::ink_dim()));
    ui.horizontal(|ui| {
        if ui
            .add_enabled(!fetching, egui::Button::new("Refresh"))
            .on_hover_text("Fetch the store's list again")
            .clicked()
        {
            fetch_store(app);
        }
        let when = fetched
            .map(|t| {
                let secs = t
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                crate::timefmt::history_time(secs)
            })
            .unwrap_or_default();
        let (text, colour) = if fetching {
            ("Fetching the store's list...".to_string(), theme::ink_dim())
        } else if let Some(e) = &error {
            let shown = if fetched.is_some() {
                format!("Could not reach the store ({e}); showing the list from {when}")
            } else {
                format!("Could not reach the store: {e}")
            };
            (shown, egui::Color32::from_rgb(0xD6, 0x21, 0x3F))
        } else if from_cache {
            (format!("List from {when}"), theme::ink_faint())
        } else if fetched.is_some() {
            (format!("Updated {when}"), theme::ink_faint())
        } else {
            (String::new(), theme::ink_faint())
        };
        if fetching {
            ui.spinner();
        }
        ui.label(RichText::new(text).size(12.0).color(colour));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.hyperlink_to("Store web page", BAPP_STORE_URL);
        });
    });
    ui.add_space(4.0);

    // The installed BApps and their serials, once per frame (not per row and
    // extension).
    let installed = bapp_store::installed_serials(&bapp_store::sources(&app.shared));
    let standing = |b: &Bapp| Standing::of(b, installed.get(&b.uuid).copied());

    // Rows: filtered and sorted once per change of the list, the filter or
    // the sort.
    let key = StoreKey {
        version,
        filter: app.ext.store_table.filter.clone(),
        sort: (app.ext.store_table.sort_col, app.ext.store_table.sort_asc),
        installed: installed.clone(),
    };
    let rows = app.ext.store_rows.rows_for(key, || {
        let s = app.ext.store.lock().unwrap_or_else(|p| p.into_inner());
        let mut rows = table::filter_rows(&s.list, &app.ext.store_table, |b| {
            format!("{} {} {}", b.name, b.author, b.kind.label())
        });
        drop(s);
        table::sort_rows(&mut rows, &app.ext.store_table, |b, col| match col {
            0 => b.name.to_lowercase(),
            1 => {
                // What needs a look first, then what is installed.
                match standing(b) {
                    Standing::Withdrawn => "3",
                    Standing::Update { .. } => "2",
                    Standing::Installed => "1",
                    Standing::NotInstalled => "0",
                }
                .into()
            }
            2 => format!("{:05}", b.rating),
            3 => format!("{:020}", b.popularity),
            4 => format!("{:020}", b.last_updated_ms),
            _ => b.kind.label().to_string(),
        });
        rows
    });
    let max_pop = rows.iter().map(|b| b.popularity).max().unwrap_or(1).max(1);
    let columns = [
        table::Column::new("Name", 260.0),
        table::Column::new("Installed", 80.0),
        table::Column::new("Rating", 80.0),
        table::Column::new("Popularity", 90.0),
        table::Column::new("Last updated", 100.0),
        table::Column::new("Type", 70.0),
        table::Column::new("Author", 160.0),
    ];
    let row_h = 22.0;
    let mut selected = app.ext.store_sel.clone();
    table::keyboard_select(
        ui.ctx(),
        &rows[..],
        &mut selected,
        &mut app.ext.store_table,
        10,
        |b| b.uuid.clone(),
    );
    let installing = app
        .ext
        .store
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .installing
        .clone();
    let table_h = (ui.available_height() * 0.55).max(160.0);
    // Column widths and visibility for the row helper (the table body holds
    // the live state mutably while it draws the rows).
    let table_state = table::TableState {
        widths: app.ext.store_table.widths.clone(),
        hidden: app.ext.store_table.hidden.clone(),
        ..Default::default()
    };
    egui::Frame::NONE.show(ui, |ui| {
        ui.set_max_height(table_h);
        table::data_table(
            ui,
            "bapp_store",
            &columns,
            &rows,
            &mut app.ext.store_table,
            row_h,
            |b, ui| {
                if selected.as_deref() == Some(b.uuid.as_str()) {
                    let rr = egui::Rect::from_min_size(
                        ui.cursor().min,
                        egui::vec2(ui.available_width(), row_h),
                    );
                    ui.painter().rect_filled(rr, 0.0, theme::selection_bg());
                }
                let ink = if b.revoked {
                    theme::ink_faint()
                } else {
                    theme::ink()
                };
                let state = match standing(b) {
                    _ if installing.contains(&b.uuid) => "Installing",
                    Standing::Withdrawn => "Withdrawn",
                    Standing::Update { .. } => "Update",
                    Standing::Installed => "Yes",
                    Standing::NotInstalled => "",
                };
                let stars = ((b.stars() + 0.5) as usize).min(5);
                let filled =
                    (((b.popularity as f64 / max_pop as f64) * 8.0).ceil() as usize).min(8);
                let row = ui
                    .horizontal(|ui| {
                        // The shared row helper keeps cells under their headers
                        // (no spacing between cells, resized and hidden columns).
                        table::cells(
                            ui,
                            &columns,
                            &table_state,
                            row_h,
                            &[
                                (0, b.name.clone(), Some(ink)),
                                (1, state.to_string(), Some(theme::ink_dim())),
                                (
                                    2,
                                    format!("{}{}", "★".repeat(stars), "☆".repeat(5 - stars)),
                                    Some(egui::Color32::from_rgb(0xE8, 0x9B, 0x1E)),
                                ),
                                (
                                    3,
                                    format!("{}{}", "▮".repeat(filled), "▯".repeat(8 - filled)),
                                    Some(theme::ink_dim()),
                                ),
                                (4, store_date(b.last_updated_ms), Some(theme::ink_dim())),
                                (5, b.kind.label().to_string(), Some(theme::ink_dim())),
                                (6, b.author.clone(), Some(theme::ink_faint())),
                            ],
                        );
                    })
                    .response
                    .interact(egui::Sense::click());
                if row.clicked() {
                    selected = Some(b.uuid.clone());
                }
                row.context_menu(table::copy_menu);
            },
        );
    });
    app.ext.store_sel = selected.clone();
    if rows.is_empty() && !fetching {
        ui.label(
            RichText::new(if app.ext.store_table.filter.trim().is_empty() {
                "No BApps to show: the store's list has not been fetched yet. Press Refresh."
            } else {
                "No BApp matches the filter."
            })
            .size(12.5)
            .color(theme::ink_dim()),
        );
    }

    ui.separator();
    let chosen = selected.and_then(|u| rows.iter().find(|b| b.uuid == u).cloned());
    match chosen {
        None => {
            ui.label(
                RichText::new("Select a BApp to see its details and install it.")
                    .size(12.5)
                    .color(theme::ink_faint()),
            );
        }
        Some(b) => bapp_detail(app, ui, &b, standing(&b), installing.contains(&b.uuid)),
    }

    ui.add_space(8.0);
    egui::CollapsingHeader::new("Extensions in this installation")
        .id_salt("local_catalogue")
        .show(ui, |ui| local_catalogue(app, ui));
}

/// The selected BApp: what it is, and Install or Update.
fn bapp_detail(
    app: &mut App,
    ui: &mut Ui,
    b: &webprobe_core::bapp_store::Bapp,
    standing: webprobe_core::bapp_store::Standing,
    installing: bool,
) {
    use webprobe_core::bapp_store::Standing;
    let installed = standing != Standing::NotInstalled;
    ui.horizontal(|ui| {
        ui.label(
            RichText::new(&b.name)
                .strong()
                .size(14.0)
                .color(theme::ink()),
        );
        ui.label(
            RichText::new(format!(
                "{} · {} · by {}",
                b.version,
                b.kind.label(),
                b.author
            ))
            .size(12.5)
            .color(theme::ink_dim()),
        );
    });
    ui.horizontal(|ui| {
        ui.label(
            RichText::new(format!(
                "Rating {:.1} of 5 · Updated {}{}",
                b.stars(),
                store_date(b.last_updated_ms),
                if b.pro_only { " · Burp Pro only" } else { "" }
            ))
            .size(12.0)
            .color(theme::ink_faint()),
        );
        ui.hyperlink_to("Store page", b.page_url());
        if !b.repo_url.is_empty() {
            ui.hyperlink_to("Source", &b.repo_url);
        }
    });
    let loadable = b.can_load();
    // A settings read at most every two seconds, so the hint follows a
    // Jython set up meanwhile (#1679).
    let needs_jython = b.kind == webprobe_core::bapp_store::BappKind::Python
        && !installed
        && !webprobe_core::bapp_store::jython_ready_recent();
    ui.horizontal(|ui| {
        if installing {
            ui.spinner();
            ui.label(
                RichText::new(if needs_jython { "Setting up Jython, then downloading and loading..." } else { "Downloading and loading..." })
                    .size(12.5)
                    .color(theme::ink_dim()),
            );
        } else if standing == Standing::Withdrawn {
            ui.label(
                RichText::new("Installed, but PortSwigger has withdrawn this BApp from the store since. It keeps running until you remove it under Extensions > Installed.")
                    .size(12.5)
                    .color(egui::Color32::from_rgb(0xD6, 0x21, 0x3F)),
            );
        } else if standing == Standing::Installed {
            ui.label(RichText::new("Installed").size(12.5).color(theme::ink_dim()));
        } else if let Standing::Update { installed } = standing {
            let resp = ui
                .add_enabled(loadable.is_ok(), egui::Button::new("Update"))
                .on_hover_text("Download the store's version, load it in place of the installed one, and delete the old files. If it does not load, the installed one stays.");
            ui.label(
                RichText::new(format!(
                    "Installed from store build {installed}; the store now has build {}.",
                    b.serial
                ))
                .size(12.5)
                .color(theme::ink_dim()),
            );
            if resp.clicked() {
                install_bapp(app, b.clone());
            }
        } else {
            let resp = ui.add_enabled(loadable.is_ok(), egui::Button::new("Install"));
            let resp = match &loadable {
                Err(why) => resp.on_disabled_hover_text(why.0.clone()),
                Ok(()) if needs_jython => resp.on_hover_text(format!(
                    "Download Jython {} (Maven Central) for Python BApps, then download this BApp and load it",
                    webprobe_core::bapp_store::JYTHON_VERSION
                )),
                Ok(()) => resp.on_hover_text("Download this BApp from the store and load it"),
            };
            if resp.clicked() {
                install_bapp(app, b.clone());
            }
        }
        if let Err(why) = &loadable
            && !installed
        {
            ui.label(RichText::new(why.0.as_str()).size(12.0).color(theme::ink_faint()));
        }
        if needs_jython && !installing {
            ui.label(
                RichText::new(format!(
                    "Python BApp: Install also downloads Jython {} from Maven Central, unless you set your own JAR under Extensions settings.",
                    webprobe_core::bapp_store::JYTHON_VERSION
                ))
                .size(12.0)
                .color(theme::ink_faint()),
            );
        }
        if b.pro_only && !installed {
            ui.label(
                RichText::new("Written for Burp Professional; parts may not work in WebProbe.")
                    .size(12.0)
                    .color(theme::ink_faint()),
            );
        }
    });
    ui.add_space(4.0);
    egui::ScrollArea::vertical()
        .id_salt("bapp_desc")
        .auto_shrink([false, true])
        .max_height(ui.available_height().max(80.0) - 40.0)
        .show(ui, |ui| {
            ui.add(
                egui::Label::new(
                    RichText::new(b.description())
                        .size(12.5)
                        .color(theme::ink_dim()),
                )
                .wrap(),
            );
        });
}

/// Start installing `b`: download, load, save the list; toasts and the
/// event log report the outcome.
fn install_bapp(app: &mut App, b: webprobe_core::bapp_store::Bapp) {
    let store = std::sync::Arc::clone(&app.ext.store);
    store
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .installing
        .insert(b.uuid.clone());
    crate::feedback::toast(
        crate::feedback::Level::Info,
        format!("Installing {} from the BApp Store", b.name),
    );
    let (uuid, name) = (b.uuid.clone(), b.name.clone());
    let shared = std::sync::Arc::clone(&app.shared);
    webprobe_core::bapp_store::install_in_background(&app.shared, b, move |res| {
        store
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .installing
            .remove(&uuid);
        match res {
            Ok(loaded) => crate::feedback::toast(
                crate::feedback::Level::Success,
                format!("Installed {name} ({loaded})"),
            ),
            Err(e) => crate::feedback::toast(
                crate::feedback::Level::Error,
                format!("Could not install {name}: {e}"),
            ),
        }
        shared.wake();
    });
}

/// The extensions shipped with this installation
/// (extensions/catalogue.json), with each entry's runtime dependencies and
/// whether they are available, and Install (loads in the background and
/// adds it to the saved extension list).
fn local_catalogue(app: &mut App, ui: &mut Ui) {
    use webprobe_core::ext_store;
    let Some(dir) = ext_store::catalogue_dir() else {
        ui.label(RichText::new("The extension catalogue could not be written out to WebProbe's data directory (set WEBPROBE_EXTENSIONS_DIR or WEBPROBE_DATA_DIR).").size(12.5).color(theme::ink_dim()));
        return;
    };
    let cat = match ext_store::load_catalogue(&dir) {
        Ok(c) => c,
        Err(e) => {
            ui.label(
                RichText::new(format!("Could not read the catalogue: {e}"))
                    .size(12.5)
                    .color(theme::ink_dim()),
            );
            return;
        }
    };
    let installed: Vec<String> = webprobe_core::ext_host::with_host(&app.shared, |h| {
        h.extensions
            .iter()
            .filter_map(|e| e.source.as_ref().map(|s| s.source.clone()))
            .collect()
    });
    let loading = app.ext.loading.load(std::sync::atomic::Ordering::SeqCst);
    egui::Grid::new("bapps")
        .striped(crate::ui_prefs::striped())
        .num_columns(5)
        .spacing([18.0, 6.0])
        .show(ui, |ui| {
            for h in ["Name", "Type", "Requires", "Detail", ""] {
                ui.label(RichText::new(h).strong());
            }
            ui.end_row();
            for entry in &cat {
                let item = entry.installed(&dir);
                let deps_ok = entry
                    .requires
                    .iter()
                    .all(|r| ext_store::requirement_available(r));
                ui.label(RichText::new(&entry.name).size(12.5).color(theme::ink()));
                ui.label(
                    RichText::new(entry.kind.label())
                        .size(12.5)
                        .color(theme::ink_dim()),
                );
                let deps = entry
                    .requires
                    .iter()
                    .map(|r| {
                        format!(
                            "{r} ({})",
                            if ext_store::requirement_available(r) {
                                "found"
                            } else {
                                "missing"
                            }
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                ui.label(
                    RichText::new(if deps.is_empty() {
                        "-".to_string()
                    } else {
                        deps
                    })
                    .size(12.5)
                    .color(if deps_ok {
                        theme::ink_dim()
                    } else {
                        egui::Color32::from_rgb(0xD6, 0x21, 0x3F)
                    }),
                );
                // A fixed width: a wrapping label in a grid otherwise shrinks to
                // one word per line.
                ui.vertical(|ui| {
                    ui.set_width(560.0);
                    ui.add(
                        egui::Label::new(
                            RichText::new(&entry.description)
                                .size(12.5)
                                .color(theme::ink_dim()),
                        )
                        .wrap(),
                    );
                });
                if installed.contains(&item.source) {
                    ui.label(
                        RichText::new("Installed")
                            .size(12.5)
                            .color(theme::ink_dim()),
                    );
                } else if ui
                    .add_enabled(deps_ok && !loading, egui::Button::new("Install"))
                    .on_disabled_hover_text(
                        "A required program is missing, or another extension is loading",
                    )
                    .clicked()
                {
                    app.ext
                        .loading
                        .store(true, std::sync::atomic::Ordering::SeqCst);
                    let (flag, shared) = (
                        std::sync::Arc::clone(&app.ext.loading),
                        std::sync::Arc::clone(&app.shared),
                    );
                    ext_store::start_in_background(&app.shared, item, move |res| {
                        flag.store(false, std::sync::atomic::Ordering::SeqCst);
                        match res {
                            Ok(name) => {
                                if let Err(e) = ext_store::save(&ext_store::current(&shared)) {
                                    shared.log(&format!("Could not save the extension list: {e}"));
                                }
                                crate::feedback::toast(
                                    crate::feedback::Level::Success,
                                    format!("Installed {name}"),
                                );
                            }
                            Err(e) => crate::feedback::toast(
                                crate::feedback::Level::Error,
                                format!("Could not install: {e}"),
                            ),
                        }
                    });
                }
                ui.end_row();
            }
        });
}

/// Extensions > Installed: the extension table (Add / Remove / Up / Down,
/// enable checkbox) and Details / Output / Errors / the extension's own tab
/// for the selection. User-added extensions are remembered (ext_store).
/// #1003: whether an extension's name matches the Installed table's
/// Search (any case; everything when the search is empty).
pub(crate) fn name_matches(name: &str, search: &str) -> bool {
    let needle = search.trim().to_lowercase();
    needle.is_empty() || name.to_lowercase().contains(&needle)
}

/// #1003: switch "Reload extension automatically when file changes" for the
/// loaded extension at `index` (the watcher starts when one asks for it).
/// False when it has no file (a built-in extension) and nothing changed.
pub(crate) fn set_auto_reload(
    shared: &std::sync::Arc<webprobe_core::net::Shared>,
    index: usize,
    on: bool,
) -> bool {
    let changed = webprobe_core::ext_host::with_host(shared, |h| {
        h.extensions
            .get_mut(index)
            .and_then(|e| e.source.as_mut())
            .map(|s| s.auto_reload = on)
            .is_some()
    });
    if changed && on {
        webprobe_core::ext_store::watch_for_changes(shared);
    }
    changed
}

/// One row of the Installed table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InstalledRow {
    /// Its place in the host's list.
    index: usize,
    enabled: bool,
    kind: String,
    name: String,
    hooks: String,
    auto_reload: Option<bool>,
}

/// The Installed table's rows, in host order; a switched-off extension is
/// one like the rest (#1796).
pub(crate) fn installed_rows(shared: &webprobe_core::net::Shared) -> Vec<InstalledRow> {
    webprobe_core::ext_host::with_host(shared, |h| {
        h.extensions
            .iter()
            .enumerate()
            .map(|(index, e)| {
                let hooks = e.hooks.hooks_registered().to_string();
                let kind = match &e.source {
                    Some(src) => src.kind.label(),
                    None if hooks.contains("sidecar") => "Java",
                    None if hooks.contains("process") => "Process",
                    None => "Rust",
                };
                let name = e.hooks.extension_name();
                InstalledRow {
                    index,
                    enabled: e.enabled,
                    kind: kind.to_string(),
                    name: if e.hooks.healthy() {
                        name.to_string()
                    } else {
                        format!("{name} (stopped)")
                    },
                    hooks: not_running_text(e.enabled, e.hooks.run_state())
                        .map_or(hooks, str::to_string),
                    auto_reload: e.source.as_ref().map(|s| s.auto_reload),
                }
            })
            .collect()
    })
}

/// What an extension that does not run is doing; `None` for one that runs.
fn not_running_text(
    enabled: bool,
    state: webprobe_core::ext_host::RunState,
) -> Option<&'static str> {
    use webprobe_core::ext_host::RunState;
    match state {
        RunState::Running => None,
        RunState::Off => Some("Switched off, not running"),
        RunState::Changing if enabled => Some("Starting..."),
        RunState::Changing => Some("Stopping..."),
    }
}

fn extensions_installed(app: &mut App, ui: &mut Ui) {
    use std::sync::atomic::Ordering as O;
    use webprobe_core::ext_store;
    let save = |app: &App| {
        if let Err(e) = ext_store::save(&ext_store::current(&app.shared)) {
            app.shared
                .log(&format!("Could not save the extension list: {e}"));
        }
    };
    let (listed, n) =
        webprobe_core::ext_host::with_host(&app.shared, |h| (h.extensions.len(), h.active().len()));
    // A row left the list on its own (a switched-on extension that did not
    // start): the selected place may hold another extension now.
    if listed < app.ext.listed {
        app.ext.sel = None;
    }
    app.ext.listed = listed;
    ui.horizontal(|ui| {
        ui.add_space(8.0);
        ui.label(
            RichText::new("Total estimated system impact:")
                .size(12.5)
                .color(theme::ink()),
        );
        ui.label(
            RichText::new(if n == 0 { "None" } else { "Low" })
                .strong()
                .size(12.5)
                .color(theme::ink()),
        );
    });
    ui.add_space(8.0);
    ui.horizontal(|ui| {
        ui.add_space(8.0);
        ui.label(
            RichText::new("WebProbe extensions")
                .strong()
                .size(14.0)
                .color(theme::ink()),
        );
    });
    ui.horizontal_wrapped(|ui| {
        ui.add_space(8.0);
        ui.label(RichText::new("Extensions let you customize WebProbe's behavior using your own or third-party code: WebProbe extensions (any program speaking the JSON-lines API, docs/extensions.md) and Montoya .jar extensions through the sidecar JVM.").size(12.5).color(theme::ink_dim()));
    });
    // Remembered extensions that failed to load this session: kept in the
    // saved list until the user forgets them, and retried on request.
    let not_loaded = webprobe_core::ext_host::with_host(&app.shared, |h| h.not_loaded.clone());
    for item in not_loaded {
        ui.horizontal(|ui| {
            ui.add_space(8.0);
            ui.label(
                RichText::new(format!(
                    "Not loaded: {} ({})",
                    item.source,
                    item.kind.label()
                ))
                .size(12.5)
                .color(theme::ink_dim()),
            );
            if ui.small_button("Retry").clicked() {
                let shared = app.shared.clone();
                ext_store::start_in_background(&app.shared, item.clone(), move |res| {
                    if res.is_ok()
                        && let Err(e) = ext_store::save(&ext_store::current(&shared))
                    {
                        shared.log(&format!("Could not save the extension list: {e}"));
                    }
                });
            }
            if ui.small_button("Forget").clicked() {
                webprobe_core::ext_host::with_host(&app.shared, |h| {
                    h.not_loaded.retain(|i| i.source != item.source);
                });
                save(app);
            }
        });
    }
    ui.add_space(6.0);
    // At startup they are started one after another, which takes a while: the
    // table has only those that run already.
    let loading = webprobe_core::ext_host::with_host(&app.shared, |h| h.startup_loading);
    // #1003: Burp's Search above the Installed table (it matches names).
    ui.horizontal(|ui| {
        ui.add_space(8.0 + 90.0 + 8.0);
        ui.label("Search:");
        ui.add(
            egui::TextEdit::singleline(&mut app.ext.search)
                .desired_width(260.0)
                .hint_text("Extension name"),
        );
        if loading {
            ui.spinner();
            ui.label("Starting the installed extensions");
        }
    });
    let mut action: Option<&str> = None;
    // The selected extension, when it has stopped and can be started again.
    let stopped = app.ext.sel.and_then(|i| {
        webprobe_core::ext_host::with_host(&app.shared, |host| {
            let e = host.extensions.get(i)?;
            (e.source.is_some() && !e.hooks.healthy()).then(|| std::sync::Arc::clone(&e.hooks))
        })
    });
    let can_restart = stopped.is_some() && !app.ext.restarting.load(O::SeqCst);
    ui.horizontal_top(|ui| {
        ui.add_space(8.0);
        ui.vertical(|ui| {
            for label in ["Add", "Remove", "Up", "Down"] {
                if ui
                    .add_sized(
                        [90.0, 22.0],
                        egui::Button::new(RichText::new(label).strong()),
                    )
                    .clicked()
                {
                    action = Some(label);
                }
            }
            if ui
                .add_enabled(
                    can_restart,
                    egui::Button::new(RichText::new("Restart").strong())
                        .min_size(egui::vec2(90.0, 22.0)),
                )
                .on_hover_text("Start this extension again, with the data it had")
                .on_disabled_hover_text("Select an extension that has stopped")
                .clicked()
            {
                action = Some("Restart");
            }
        });
        let cols = [
            crate::table::Column::new("Loaded", 60.0),
            crate::table::Column::new("Type", 70.0),
            crate::table::Column::new("Name", 360.0),
            crate::table::Column::new("Hooks", 300.0),
            crate::table::Column::new("Auto-reload", 90.0),
        ];
        let search = app.ext.search.clone();
        let rows: Vec<InstalledRow> = installed_rows(&app.shared)
            .into_iter()
            .filter(|r| name_matches(&r.name, &search))
            .collect();
        let mut st = app.ext.table.clone();
        let mut rows = rows;
        // #1703: say why the list is empty.
        st.empty_message = Some(if loading {
            String::new()
        } else if search.trim().is_empty() {
            "No extensions installed. Add one with the Add button, or drop its file here.".into()
        } else {
            "No extension matches the search.".into()
        });
        crate::table::sort_rows(&mut rows, &st, |r, col| match col {
            0 => r.enabled.to_string(),
            1 => r.kind.clone(),
            2 => r.name.clone(),
            3 => r.hooks.clone(),
            _ => format!("{:?}", r.auto_reload),
        });
        let mut pick = None;
        let mut toggle = None;
        let mut auto_toggle = None;
        crate::table::keyboard_select(ui.ctx(), &rows, &mut app.ext.sel, &mut st, 6, |r| r.index);
        let sel = app.ext.sel;
        let shown = st.view();
        ui.allocate_ui_with_layout(
            egui::vec2(ui.available_width() - 16.0, 160.0),
            egui::Layout::top_down(egui::Align::Min),
            |ui| {
                crate::table::table_body(
                    ui,
                    "ext_rows",
                    &cols,
                    &rows,
                    &mut st,
                    19.0,
                    130.0,
                    &mut |row, ui| {
                        let InstalledRow {
                            index: i,
                            enabled: en,
                            kind: ty,
                            name,
                            hooks,
                            auto_reload: auto,
                        } = row;
                        let rr = egui::Rect::from_min_size(
                            ui.cursor().min,
                            egui::vec2(ui.available_width(), 19.0),
                        );
                        if sel == Some(*i) {
                            ui.painter().rect_filled(rr, 0.0, theme::selection_bg());
                        }
                        let row = ui
                            .horizontal(|ui| {
                                let mut on = *en;
                                if shown.is_visible(0) {
                                    let width = shown.width_of(&cols, 0) + crate::table::DIVIDER;
                                    ui.allocate_ui(egui::vec2(width, 19.0), |ui| {
                                        // The checkbox alone is narrower.
                                        ui.set_min_width(width);
                                        if ui.checkbox(&mut on, "").changed() {
                                            toggle = Some((*i, on));
                                        }
                                    });
                                }
                                let texts = [
                                    (1, ty.clone(), None),
                                    (2, name.clone(), None),
                                    (3, hooks.clone(), None),
                                ];
                                crate::table::cells(ui, &cols, &shown, 19.0, &texts);
                                // #1003: "Reload extension automatically when
                                // file changes" (#1002); built-in extensions
                                // have no file to watch.
                                let mut on = auto.unwrap_or(false);
                                if ui
                                    .add_enabled(auto.is_some(), egui::Checkbox::new(&mut on, ""))
                                    .on_hover_text(
                                        "Reload extension automatically when file changes",
                                    )
                                    .changed()
                                {
                                    auto_toggle = Some((*i, on));
                                }
                            })
                            .response
                            .interact(egui::Sense::click());
                        if row.clicked() {
                            pick = Some(*i);
                        }
                        crate::table::note_row_in(ui, row.rect, || {
                            format!("{ty}\t{name}\t{hooks}")
                        });
                        row.context_menu(crate::table::copy_menu);
                    },
                );
            },
        );
        app.ext.table = st;
        if pick.is_some() {
            app.ext.sel = pick;
        }
        if let Some((i, on)) = auto_toggle
            && set_auto_reload(&app.shared, i, on)
        {
            save(app);
        }
        // Started or stopped in the background (#1796).
        if let Some((i, on)) = toggle
            && ext_store::set_enabled(&app.shared, i, on)
        {
            save(app);
        }
    });
    match action {
        Some("Add") => app.ext.open_add_dialog(),
        Some("Remove") => {
            if let Some(i) = app.ext.sel.take() {
                let removed = webprobe_core::ext_host::with_host(&app.shared, |host| {
                    (i < host.extensions.len()).then(|| host.extensions.remove(i))
                });
                if let Some(e) = removed {
                    app.shared
                        .log(&format!("Removed extension {}", e.hooks.extension_name()));
                    let source = e.source.as_ref().map(|s| s.source.clone());
                    // Unloaded before its files are deleted.
                    drop(e);
                    save(app);
                    if let Some(source) = source {
                        webprobe_core::bapp_file::removed_in_background(&app.shared, &source);
                    }
                }
            }
        }
        Some("Restart") => {
            if let Some(hooks) = stopped {
                app.ext.restarting.store(true, O::SeqCst);
                let busy = std::sync::Arc::clone(&app.ext.restarting);
                webprobe_core::ext_store::restart_in_background(&app.shared, hooks, move || {
                    busy.store(false, O::SeqCst);
                });
            }
        }
        Some(dir @ ("Up" | "Down")) => {
            if let Some(i) = app.ext.sel {
                let moved = webprobe_core::ext_host::with_host(&app.shared, |host| {
                    let j = if dir == "Up" {
                        i.checked_sub(1)
                    } else {
                        (i + 1 < host.extensions.len()).then_some(i + 1)
                    };
                    j.inspect(|&j| host.extensions.swap(i, j))
                });
                if let Some(j) = moved {
                    app.ext.sel = Some(j);
                    save(app);
                }
            }
        }
        _ => {}
    }
    ui.add_space(8.0);
    let sel = app.ext.sel.and_then(|i| {
        webprobe_core::ext_host::with_host(&app.shared, |host| {
            host.extensions
                .get(i)
                .map(|e| (e.enabled, std::sync::Arc::clone(&e.hooks), e.source.clone()))
        })
    });
    let own_tab = sel.as_ref().and_then(|(_, h, _)| h.tab_title());
    let mut labels = vec![
        "Details".to_string(),
        "Output".to_string(),
        "Errors".to_string(),
    ];
    labels.extend(own_tab.clone());
    if app.ext.detail >= labels.len() {
        app.ext.detail = 0;
    }
    ui.horizontal(|ui| {
        ui.add_space(8.0);
        let refs: Vec<&str> = labels.iter().map(String::as_str).collect();
        if let Some(v) = crate::msgpane::underline_tabs(ui, &refs, app.ext.detail, 13.0) {
            app.ext.detail = v;
        }
    });
    let r = ui.cursor();
    ui.painter().hline(
        ui.max_rect().x_range(),
        r.top(),
        egui::Stroke::new(1.0, theme::line()),
    );
    ui.add_space(6.0);
    // The extension's tab: refresh its text off the UI thread about once a second.
    if let (3, Some((_, hooks, _))) = (app.ext.detail, &sel) {
        let now = ui.input(|i| i.time);
        if now - app.ext.tab_at > 1.0 && !app.ext.tab_busy.swap(true, O::SeqCst) {
            app.ext.tab_at = now;
            // `refresh_tab` calls blocking `fetch_tab` / `self.call`. Run it
            // off this frame; the tab label keeps the cached `tab_content`.
            crate::ext_menu::refresh_tab_off_ui(
                std::sync::Arc::clone(hooks),
                std::sync::Arc::clone(&app.ext.tab_busy),
                std::sync::Arc::clone(&app.shared),
                ui.ctx().clone(),
            );
        }
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_secs(1));
    }
    egui::ScrollArea::vertical()
        .id_salt("ext_detail")
        .auto_shrink([false, false])
        .show(ui, |ui| match (app.ext.detail, &sel) {
            (_, None) => {
                ui.label(
                    RichText::new("Select an extension to see its details, output and errors.")
                        .size(12.5)
                        .color(theme::ink_dim()),
                );
            }
            (0, Some((en, hooks, source))) => {
                egui::Grid::new("ext_det")
                    .num_columns(2)
                    .spacing([20.0, 6.0])
                    .show(ui, |ui| {
                        let mut rows = vec![
                            (
                                "Extension loaded",
                                if *en {
                                    "Yes".to_string()
                                } else {
                                    "No".to_string()
                                },
                            ),
                            ("Name", hooks.extension_name().to_string()),
                            (
                                "Status",
                                if let Some(text) = not_running_text(*en, hooks.run_state()) {
                                    text.to_string()
                                } else if hooks.healthy() {
                                    "Running".to_string()
                                } else {
                                    "Stopped (hooks pass everything through); see Errors, or Restart it"
                                        .to_string()
                                },
                            ),
                            ("Hooks registered", hooks.hooks_registered().to_string()),
                        ];
                        if let Some(src) = source {
                            rows.push(("Source", format!("{} {}", src.kind.label(), src.source)));
                            // Dependency view: the runtime it needs and whether
                            // it is there. A Wasm extension's runtime is
                            // embedded, so there is nothing to find on PATH.
                            match webprobe_core::ext_store::runtime_of(src) {
                                Some(rt) => {
                                    // A Java extension runs on whichever Java
                                    // the lookup finds, not only PATH's.
                                    let java = src.kind == webprobe_core::ext_store::Kind::Java;
                                    let id = egui::Id::unique(("ext_runtime", java, &rt));
                                    let ok = *crate::disk_view::look(ui.ctx(), id, || {
                                        if java {
                                            webprobe_core::ext_store::requirement_available(&rt)
                                        } else {
                                            webprobe_core::ext_store::program_available(&rt)
                                        }
                                    });
                                    let absent = if java {
                                        "not found"
                                    } else {
                                        "not found on PATH"
                                    };
                                    rows.push((
                                        "Runtime",
                                        format!("{rt} ({})", if ok { "available" } else { absent }),
                                    ));
                                }
                                None => rows.push((
                                    "Runtime",
                                    "wasmtime (embedded in WebProbe)".to_string(),
                                )),
                            }
                        }
                        if let Some(t) = hooks.tab_title() {
                            rows.push(("Tab", t));
                        }
                        if let Some(src) = source {
                            rows.extend(crate::bapp_file_ui::details(&app.shared, src));
                        }
                        for (k, v) in rows {
                            ui.label(RichText::new(k).size(12.5).color(theme::ink()));
                            ui.label(RichText::new(v).size(12.5).color(theme::ink_dim()));
                            ui.end_row();
                        }
                    });
                if let Some(src) = source {
                    crate::bapp_file_ui::description(app, ui, src);
                }
                if let Some(u) = hooks.ui() {
                    ext_ui_section(ui, hooks.as_ref(), &u);
                }
                let defs = hooks.issue_definitions();
                if !defs.is_empty() {
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new("Issue types")
                            .strong()
                            .size(12.5)
                            .color(theme::ink()),
                    );
                    egui::Grid::new("ext_issue_defs")
                        .striped(crate::ui_prefs::striped())
                        .num_columns(3)
                        .spacing([16.0, 4.0])
                        .show(ui, |ui| {
                            for d in defs {
                                ui.label(RichText::new(&d.name).size(12.5).color(theme::ink()));
                                ui.label(
                                    RichText::new(&d.severity)
                                        .size(12.5)
                                        .color(theme::ink_dim()),
                                );
                                ui.label(
                                    RichText::new(&d.description)
                                        .size(12.5)
                                        .color(theme::ink_dim()),
                                );
                                ui.end_row();
                            }
                        });
                }
            }
            (3, Some((_, hooks, _))) => {
                let text = hooks.tab_content();
                ui.label(
                    RichText::new(if text.is_empty() {
                        "(no content yet)".to_string()
                    } else {
                        text
                    })
                    .monospace()
                    .size(12.5)
                    .color(theme::ink()),
                );
            }
            (k, Some((_, hooks, src))) => {
                let want_err = k == 2;
                // #1002: a stream routed to a file or the console says
                // where it went; the lines kept here are the last ones.
                let stream = if want_err {
                    webprobe_core::ext_store::Stream::Errors
                } else {
                    webprobe_core::ext_store::Stream::Output
                };
                if let Some(note) = src.as_ref().and_then(|s| s.routing.elsewhere(stream)) {
                    ui.label(
                        RichText::new(format!("{note}. The last lines are kept here too."))
                            .size(12.5)
                            .color(theme::ink_dim()),
                    );
                }
                let name = hooks.extension_name().to_string();
                let about = |e: &&String| {
                    e.contains(name.as_str()) || e.contains("Sidecar") || e.contains("Extension")
                };
                let of_stream = |e: &&String| {
                    let e = e.to_ascii_lowercase();
                    (e.contains("fail") || e.contains("error")) == want_err
                };
                let events: Vec<String> = (app.shared.events.lock().iter())
                    .filter(about)
                    .filter(of_stream)
                    .cloned()
                    .collect();
                for e in events
                    .into_iter()
                    .chain(stream_lines(hooks.as_ref(), want_err))
                {
                    ui.label(
                        RichText::new(e)
                            .monospace()
                            .size(12.0)
                            .color(theme::ink_dim()),
                    );
                }
            }
        });
    crate::bapp_file_ui::take_dropped(app, ui);
    add_dialog(app, ui.ctx());
}

/// The Add dialog's result screen (#1002): whether the load worked, and
/// the extension's output and errors (or why it failed).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AddResult {
    pub loaded: bool,
    pub name: String,
    pub output: Vec<String>,
    pub errors: Vec<String>,
    /// The instance just added: its lines are read as they arrive, so
    /// startup output written after the load still shows (#1002 review).
    pub live: Option<webprobe_core::ext_store::LiveHooks>,
}

impl AddResult {
    /// The output and error lines to show now.
    pub fn lines(&self) -> (Vec<String>, Vec<String>) {
        match &self.live {
            Some(live) => split_streams(live.lines()),
            None => (self.output.clone(), self.errors.clone()),
        }
    }
}

/// #1002: an extension's kept lines split into its output and its errors.
/// Sidecar lines carry "[out] " / "[error] "; a process extension's are
/// "stderr: " lines (errors).
/// The lines an installed extension's Output (`want_err` false) or Errors
/// tab shows. The sidecar keeps both streams in one list, `[out] ` marking
/// the extension's output; before this the Errors tab showed all of it and
/// the Output tab showed none (an extension's printOutput was invisible
/// where Burp shows it).
pub(crate) fn stream_lines(
    hooks: &dyn webprobe_core::ext_host::ProxyHooks,
    want_err: bool,
) -> Vec<String> {
    let (output, errors) = split_streams(hooks.errors());
    if want_err { errors } else { output }
}

pub(crate) fn split_streams(lines: Vec<String>) -> (Vec<String>, Vec<String>) {
    let mut output = Vec::new();
    let mut errors = Vec::new();
    for line in lines {
        if let Some(rest) = line.strip_prefix("[out] ") {
            output.push(rest.to_string());
        } else if line.starts_with("[event ") {
            // #1210: an event the extension raised (raiseInfoEvent and the
            // like) goes to the Event log, as in Burp, not to Errors; Errors
            // holds what the extension wrote to its error stream.
            continue;
        } else {
            errors.push(
                line.strip_prefix("[error] ")
                    .or_else(|| line.strip_prefix("stderr: "))
                    .unwrap_or(&line)
                    .to_string(),
            );
        }
    }
    (output, errors)
}

/// The result screen for a finished load from the Add dialog.
pub(crate) fn add_result_of(
    res: Result<(String, webprobe_core::ext_store::LiveHooks), String>,
) -> AddResult {
    match res {
        Ok((name, live)) => AddResult {
            loaded: true,
            name,
            live: Some(live),
            ..AddResult::default()
        },
        Err(e) => AddResult {
            loaded: false,
            errors: e.split(" | ").map(str::to_string).collect(),
            ..AddResult::default()
        },
    }
}

/// Puts how the install of a BApp's file ended on the dialog's result screen.
fn bapp_done(app: &App) -> impl FnOnce(crate::bapp_file_ui::Ended) + Send + 'static {
    let slot = std::sync::Arc::clone(&app.ext.add_result);
    let loading = std::sync::Arc::clone(&app.ext.loading);
    let shared = std::sync::Arc::clone(&app.shared);
    move |result| {
        let result = match result {
            Ok((name, live)) => AddResult {
                loaded: true,
                name,
                live,
                ..Default::default()
            },
            Err(e) => add_result_of(Err(e.0)),
        };
        if let Ok(mut slot) = slot.lock() {
            *slot = Some(result);
        }
        loading.store(false, std::sync::atomic::Ordering::SeqCst);
        shared.wake();
    }
}

/// One stream's choice in the Add dialog: Burp's three destinations.
fn stream_choice(
    ui: &mut Ui,
    title: &str,
    to: &mut webprobe_core::ext_store::OutputTo,
    file: &mut String,
    enabled: bool,
) {
    ui.label(RichText::new(title).strong().size(12.5));
    ui.add_enabled_ui(enabled, |ui| {
        ui.radio_value(
            to,
            webprobe_core::ext_store::OutputTo::Console,
            "Output to system console",
        );
        ui.horizontal(|ui| {
            ui.radio_value(
                to,
                webprobe_core::ext_store::OutputTo::File,
                "Save to file:",
            );
            ui.add_enabled(
                *to == webprobe_core::ext_store::OutputTo::File,
                egui::TextEdit::singleline(file)
                    .hint_text("/path/to/output.txt")
                    .desired_width(300.0),
            );
        });
        ui.radio_value(to, webprobe_core::ext_store::OutputTo::Ui, "Show in UI");
    });
}

/// Burp's "Load extension" dialog: the details, then the load's result
/// with its output and errors (#1002).
fn add_dialog(app: &mut App, ctx: &egui::Context) {
    if !app.ext.add_open {
        return;
    }
    let mut open = true;
    let mut close = false;
    let loading = app.ext.loading.load(std::sync::atomic::Ordering::SeqCst);
    let result = app.ext.add_result.lock().ok().and_then(|r| r.clone());
    // #1009: "Hide the load dialog" closes it once the extension loaded.
    if result.as_ref().is_some_and(|r| r.loaded)
        && webprobe_core::ext_store::load_ext_settings().hide_reload_dialog
    {
        if let Some(r) = &result {
            crate::feedback::toast(
                crate::feedback::Level::Success,
                format!("Extension loaded: {}", r.name),
            );
        }
        app.ext.add_open = false;
        if let Ok(mut r) = app.ext.add_result.lock() {
            *r = None;
        }
        return;
    }
    crate::dialog::window("Load extension")
        .default_pos(crate::theme::window_pos(ctx))
        .default_width(600.0)
        .show_dialog(ctx, &mut open, |ui| {
            if let Some(r) = &result {
                ui.label(
                    RichText::new(if r.loaded {
                        format!("The extension loaded successfully: {}", r.name)
                    } else {
                        "The extension failed to load".to_string()
                    })
                    .strong()
                    .size(13.0)
                    .color(if r.loaded {
                        theme::ink()
                    } else {
                        crate::theme::bad()
                    }),
                );
                let (output, errors) = r.lines();
                for (title, lines, id) in [
                    ("Output", &output, "ext_add_out"),
                    ("Errors", &errors, "ext_add_err"),
                ] {
                    ui.add_space(6.0);
                    ui.label(RichText::new(title).strong().size(12.5));
                    egui::ScrollArea::vertical()
                        .id_salt(id)
                        .max_height(140.0)
                        .auto_shrink([false, true])
                        .show(ui, |ui| {
                            if lines.is_empty() {
                                ui.label(
                                    RichText::new("(none)").size(12.0).color(theme::ink_faint()),
                                );
                            }
                            for l in lines {
                                ui.label(
                                    RichText::new(l)
                                        .monospace()
                                        .size(12.0)
                                        .color(theme::ink_dim()),
                                );
                            }
                        });
                }
                ui.add_space(8.0);
                if ui.button("Close").clicked() {
                    close = true;
                }
                return;
            }
            if let Some(wanted) = crate::bapp_file_ui::question(app, ui, bapp_done(app)) {
                close = !wanted;
                return;
            }
            ui.label(RichText::new("Extension details").strong().size(13.0));
            ui.horizontal(|ui| {
                ui.label("Extension type:");
                ui.radio_value(
                    &mut app.ext.add_kind,
                    webprobe_core::ext_store::Kind::Process,
                    "WebProbe (process)",
                );
                ui.radio_value(
                    &mut app.ext.add_kind,
                    webprobe_core::ext_store::Kind::Java,
                    "Java, Python or Ruby (sidecar JVM)",
                );
                ui.radio_value(
                    &mut app.ext.add_kind,
                    webprobe_core::ext_store::Kind::Wasm,
                    "WebAssembly (sandboxed)",
                );
            });
            ui.horizontal(|ui| {
                let (label, hint) = match app.ext.add_kind {
                    webprobe_core::ext_store::Kind::Process => (
                        "Command:",
                        "python3 -I extensions/examples/marker_reflection.py",
                    ),
                    webprobe_core::ext_store::Kind::Java => {
                        ("Extension file (.jar, .bapp, .py or .rb):", "/path/to/extension.jar")
                    }
                    webprobe_core::ext_store::Kind::Wasm => (
                        "Extension manifest (extension.toml):",
                        "/path/to/extension/extension.toml",
                    ),
                };
                ui.label(label);
                ui.add_enabled_ui(!loading, |ui| {
                    crate::file_chooser::path_field(
                        ui,
                        "extension_add",
                        &mut app.ext.add_path,
                        hint,
                        390.0,
                        crate::file_chooser::Mode::Open,
                    );
                });
            });
            if app.ext.add_kind == webprobe_core::ext_store::Kind::Wasm {
                let note = if cfg!(feature = "wasm-ext") {
                    "The module is checked against its manifest (SHA-256) and runs in a sandbox."
                } else {
                    "The module is checked against its manifest (SHA-256), but this build has no Wasm runtime to start it."
                };
                ui.label(RichText::new(note).size(12.0).color(theme::ink_dim()));
                ui.add_space(4.0);
            }
            let bundle = webprobe_core::bapp_file::is_bundle(&app.ext.add_path);
            ui.add_enabled(
                !loading && !bundle,
                egui::Checkbox::new(
                    &mut app.ext.add_auto_reload,
                    "Reload extension automatically when file changes",
                ),
            )
            .on_disabled_hover_text("A BApp is loaded from a copy of its file");
            ui.add_space(6.0);
            let routing = &mut app.ext.add_routing;
            stream_choice(
                ui,
                "Standard output",
                &mut routing.output,
                &mut routing.output_file,
                !loading,
            );
            ui.add_space(4.0);
            stream_choice(
                ui,
                "Standard error",
                &mut routing.errors,
                &mut routing.errors_file,
                !loading,
            );
            ui.add_space(8.0);
            let problem = app.ext.add_routing.problem();
            ui.horizontal(|ui| {
                let next = egui::Button::new(
                    RichText::new(if loading { "Loading..." } else { "Next" })
                        .strong()
                        .color(egui::Color32::WHITE),
                )
                .fill(theme::accent_strong());
                if ui
                    .add_enabled(
                        !loading && !app.ext.add_path.trim().is_empty() && problem.is_none(),
                        next,
                    )
                    .on_disabled_hover_text(problem.unwrap_or("Enter the extension first"))
                    .clicked()
                {
                    if webprobe_core::bapp_file::is_bundle(&app.ext.add_path) {
                        let done = bapp_done(app);
                        crate::bapp_file_ui::read(app, done);
                        return;
                    }
                    let item = webprobe_core::ext_store::Installed {
                        kind: app.ext.add_kind,
                        source: app.ext.add_path.trim().to_string(),
                        enabled: true,
                        routing: app.ext.add_routing.clone(),
                        auto_reload: app.ext.add_auto_reload,
                    };
                    app.ext
                        .loading
                        .store(true, std::sync::atomic::Ordering::SeqCst);
                    let (flag, slot, shared) = (
                        std::sync::Arc::clone(&app.ext.loading),
                        std::sync::Arc::clone(&app.ext.add_result),
                        std::sync::Arc::clone(&app.shared),
                    );
                    webprobe_core::ext_store::start_in_background_live(
                        &app.shared,
                        item,
                        move |res| {
                            if res.is_ok()
                                && let Err(e) = webprobe_core::ext_store::save(
                                    &webprobe_core::ext_store::current(&shared),
                                )
                            {
                                shared.log(&format!("Could not save the extension list: {e}"));
                            }
                            let r = add_result_of(res.map_err(|e| e.to_string()));
                            if let Ok(mut g) = slot.lock() {
                                *g = Some(r);
                            }
                            flag.store(false, std::sync::atomic::Ordering::SeqCst);
                            shared.wake();
                        },
                    );
                }
                if ui.button("Cancel").clicked() {
                    close = true;
                }
            });
        });
    if !open || close {
        app.ext.add_open = false;
        app.ext.bapp_ask.clear();
        if let Ok(mut r) = app.ext.add_result.lock() {
            *r = None;
        }
    }
}

/// The Montoya extension's own UI in the Extensions tab: its registered
/// tabs with "Open", or why they cannot be shown.
fn ext_ui_section(
    ui: &mut egui::Ui,
    hooks: &dyn webprobe_core::ext_host::ProxyHooks,
    u: &webprobe_core::ext_host::ExtUi,
) {
    let engine = u.active_checks + u.passive_checks + u.generators.len() + u.processors.len() > 0;
    if u.tabs.is_empty()
        && u.menu_providers == 0
        && u.request_editors + u.response_editors == 0
        && !engine
    {
        return;
    }
    ui.add_space(8.0);
    ui.label(
        RichText::new("Extension UI")
            .strong()
            .size(12.5)
            .color(theme::ink()),
    );
    ui.label(
        RichText::new(if u.headless {
            "This extension's JVM runs without a display, so its Swing tabs and editors cannot be shown. Its context-menu items still work."
        } else {
            "Swing tabs and editors are shown in a window owned by the extension's JVM; WebProbe cannot embed Swing in its own window."
        })
        .size(12.0)
        .color(theme::ink_dim()),
    );
    egui::Grid::new("ext_ui_tabs")
        .num_columns(2)
        .spacing([16.0, 4.0])
        .show(ui, |ui| {
            for t in &u.tabs {
                ui.label(RichText::new(t).size(12.5).color(theme::ink()));
                if ui
                    .add_enabled(!u.headless, egui::Button::new("Open"))
                    .on_hover_text("Show the extension's window")
                    .clicked()
                {
                    hooks.show_window();
                }
                ui.end_row();
            }
        });
    let mut also = Vec::new();
    if u.menu_providers > 0 {
        also.push(
            "context-menu items (under Extensions in Proxy history and Repeater menus)".to_string(),
        );
    }
    if u.request_editors + u.response_editors > 0 {
        also.push(webprobe_core::util::plurals(format!(
            "{} message editor(s) (buttons beside Pretty, Raw and Hex, for the messages they handle)",
            u.request_editors + u.response_editors
        )));
    }
    if u.active_checks + u.passive_checks > 0 {
        also.push(webprobe_core::util::plurals(format!(
            "{} active and {} passive scan check(s) (run in every scan)",
            u.active_checks, u.passive_checks
        )));
    }
    if !u.generators.is_empty() {
        also.push(format!(
            "Intruder payload generators {} (payload type Extension-generated)",
            u.generators.join(", ")
        ));
    }
    if !u.processors.is_empty() {
        also.push(format!(
            "Intruder payload processors {} (Intruder > Payloads > Extension processor)",
            u.processors.join(", ")
        ));
    }
    if !also.is_empty() {
        ui.label(
            RichText::new(format!("Also registered: {}.", also.join("; ")))
                .size(12.0)
                .color(theme::ink_dim()),
        );
    }
}
/// Extensions > Custom scan checks: the loaded BChecks (R-14), each with
/// its validation state, a file picker by path (the same pattern as
/// Sequencer's load), and Remove. Loaded checks run in every audit.
/// Cached BCheck parse summaries for the UI: (name, description) or the
/// joined error string, recomputed only when the source list changes.
#[derive(Default)]
pub struct BcheckUiCache {
    sources: Vec<String>,
    summaries: Vec<Result<(String, Option<String>), String>>,
}

impl BcheckUiCache {
    fn refresh(&mut self, sources: &[String]) {
        if self.sources == sources {
            return;
        }
        self.sources = sources.to_vec();
        self.summaries = sources
            .iter()
            .map(|s| match webprobe_core::bcheck::parse(s) {
                Ok(def) => Ok((def.metadata.name.clone(), def.metadata.description.clone())),
                Err(errs) => Err(errs
                    .iter()
                    .map(|e| format!("line {}: {}", e.line, e.message))
                    .collect::<Vec<_>>()
                    .join("; ")),
            })
            .collect();
    }
}

/// What the BApp Store's rows were built from.
#[derive(Clone, PartialEq)]
pub struct StoreKey {
    /// The fetched list's version.
    pub version: u64,
    pub filter: String,
    pub sort: (usize, bool),
    /// The installed BApps and their serials, for the "Installed" column.
    pub installed: std::collections::BTreeMap<String, Option<u32>>,
}

/// The largest BCheck file the UI loads: definitions are kilobytes of
/// text, and an unbounded read lets a mistyped path stall the UI.
const BCHECK_MAX_FILE_BYTES: u64 = 1_048_576;

/// The Custom scan checks tab scrolls as a whole: the editor and the
/// tester below the library can be taller than the window.
fn bcheck_checks(app: &mut App, ui: &mut Ui) {
    egui::ScrollArea::vertical()
        .id_salt("bcheck_checks_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| bcheck_checks_body(app, ui));
}

fn bcheck_checks_body(app: &mut App, ui: &mut Ui) {
    ui.horizontal(|ui| {
        ui.add_space(8.0);
        ui.label(
            RichText::new("Custom scan checks (BChecks)")
                .strong()
                .size(14.0)
                .color(theme::ink()),
        );
    });
    ui.horizontal(|ui| {
        ui.add_space(8.0);
        ui.label(RichText::new("BChecks are PortSwigger's definition language for custom scan checks (v2-beta). Loaded checks run in every audit: passive checks on the traffic, active checks per request, host, path and insertion point.").size(12.5).color(theme::ink_dim()));
    });
    ui.add_space(6.0);
    bcheck_library_table(app, ui);
    ui.add_space(10.0);
    ui.horizontal(|ui| {
        ui.add_space(8.0);
        ui.label(
            RichText::new("Loaded in this project")
                .strong()
                .size(13.0)
                .color(theme::ink()),
        );
    });
    // Copy the sources out and drop the lock immediately: the scanner
    // threads take the same mutex, and parsing must never happen under it.
    let sources = webprobe_core::scan_config::shared_config(&app.shared)
        .lock()
        .bchecks
        .clone();
    app.ext.bcheck_ui_cache.refresh(&sources);
    let mut remove: Option<usize> = None;
    {
        if sources.is_empty() {
            ui.horizontal(|ui| {
                ui.add_space(8.0);
                ui.label(
                    RichText::new("No BChecks loaded.")
                        .size(12.5)
                        .color(theme::ink_dim()),
                );
            });
        }
        for (i, summary) in app.ext.bcheck_ui_cache.summaries.iter().enumerate() {
            ui.horizontal(|ui| {
                ui.add_space(8.0);
                match summary {
                    Ok((name, description)) => {
                        ui.label(RichText::new(name).strong().size(12.5).color(theme::ink()));
                        if let Some(d) = description {
                            ui.label(RichText::new(d).size(12.5).color(theme::ink_dim()));
                        }
                    }
                    Err(msg) => {
                        ui.label(
                            RichText::new(format!("Invalid BCheck ({msg}); it does not run."))
                                .size(12.5)
                                .color(crate::theme::bad()),
                        );
                    }
                }
                if ui.small_button("Remove").clicked() {
                    remove = Some(i);
                }
            });
        }
    }
    if let Some(i) = remove {
        webprobe_core::scan_config::shared_config(&app.shared)
            .lock()
            .bchecks
            .remove(i);
    }
    ui.add_space(6.0);
    ui.horizontal(|ui| {
        ui.add_space(8.0);
        ui.label(RichText::new("File:").size(12.5).color(theme::ink()));
        crate::file_chooser::path_field(
            ui,
            "bcheck_load",
            &mut app.ext.bcheck_load_path,
            "/path/to/check.bcheck",
            390.0,
            crate::file_chooser::Mode::Open,
        );
        if ui.button("Load").clicked() {
            let path = app.ext.bcheck_load_path.trim();
            let too_big = std::fs::metadata(path)
                .map(|m| m.len() > BCHECK_MAX_FILE_BYTES)
                .unwrap_or(false);
            if too_big {
                app.shared
                    .log("BCheck not loaded: the file is over the 1 MiB limit");
            } else {
                match std::fs::read_to_string(path) {
                    Err(e) => app
                        .shared
                        .log(&format!("Could not read the BCheck file: {e}")),
                    Ok(src) => match webprobe_core::bcheck::parse(&src) {
                        Ok(def) => {
                            app.shared
                                .log(&format!("Loaded BCheck \"{}\"", def.metadata.name));
                            webprobe_core::scan_config::shared_config(&app.shared)
                                .lock()
                                .bchecks
                                .push(src);
                        }
                        Err(errs) => {
                            let msg = errs
                                .iter()
                                .map(|e| format!("line {}: {}", e.line, e.message))
                                .collect::<Vec<_>>()
                                .join("; ");
                            app.shared.log(&format!("BCheck not loaded: {msg}"));
                        }
                    },
                }
            }
        }
    });
}

/// #1007: the BCheck library (per user): Search, Import, New, the table
/// (Name, Author, Tags, Enabled) and an editor for the selected check.
fn bcheck_library_table(app: &mut App, ui: &mut Ui) {
    let Some(dir) = webprobe_core::bcheck_library::library_dir() else {
        ui.label(
            RichText::new("No configuration folder: the BCheck library is unavailable.").size(12.5),
        );
        return;
    };
    let id = egui::Id::unique("bcheck_library_ui");
    let mut st: BcheckLibraryUi = ui.data_mut(|d| d.get_temp(id)).unwrap_or_default();
    let confirm_delete = egui::Id::unique("bcheck_library_delete");
    let mut changed = false;
    let mut open_bambda_library = false;
    let report = |r: Result<String, String>| match r {
        Ok(m) => crate::feedback::toast(crate::feedback::Level::Success, m),
        Err(m) => crate::feedback::toast(crate::feedback::Level::Error, m),
    };
    ui.horizontal(|ui| {
        ui.add_space(8.0);
        ui.label(RichText::new("Search").size(12.5));
        ui.add(egui::TextEdit::singleline(&mut st.search).desired_width(180.0));
        ui.add_space(12.0);
        crate::file_chooser::path_field(
            ui,
            "bcheck_import",
            &mut st.import_path,
            "/path/to/check.bcheck",
            280.0,
            crate::file_chooser::Mode::Open,
        );
        if ui.button("Import").clicked() {
            let r = webprobe_core::bcheck_library::import(
                &dir,
                std::path::Path::new(st.import_path.trim()),
            );
            changed |= r.is_ok();
            report(
                r.map(|f| format!("Imported {f} into the BCheck library"))
                    .map_err(|e| format!("BCheck not imported: {e}")),
            );
        }
        ui.add_space(12.0);
        crate::file_chooser::path_field(
            ui,
            "bcheck_export",
            &mut st.export_path,
            "/path/to/export.bcheck",
            220.0,
            crate::file_chooser::Mode::Save,
        );
        if ui.button("New").clicked() {
            match webprobe_core::bcheck_library::write_new(
                &dir,
                "New check",
                webprobe_core::bcheck_library::TEMPLATE,
            ) {
                Ok(f) => {
                    st.editing = Some((f, webprobe_core::bcheck_library::TEMPLATE.to_string()));
                    changed = true;
                }
                Err(e) => report(Err(format!("Could not create a BCheck: {e}"))),
            }
        }
    });
    let listed = egui::Id::unique("bcheck_library_list");
    if changed {
        crate::disk_view::forget::<Vec<LibraryEntry>>(ui.ctx(), listed);
    }
    let rows = crate::disk_view::look(ui.ctx(), listed, || {
        webprobe_core::bcheck_library::list(&dir)
    });
    let bambdas = bambda_check_states(app, ui);
    let shown = library_rows(&rows, &bambdas, &st.search);
    egui::Grid::new("bcheck_library_grid")
        .striped(crate::ui_prefs::striped())
        .num_columns(6)
        .show(ui, |g| {
            for h in ["Enabled", "Name", "Type", "Author", "Tags", ""] {
                g.label(RichText::new(h).size(11.5).color(theme::ink_faint()));
            }
            g.end_row();
            for r in &shown {
                let mut on = r.enabled;
                match r.kind {
                    CheckKind::BCheck => {
                        if g.checkbox(&mut on, "").changed() {
                            if let Err(e) =
                                webprobe_core::bcheck_library::set_enabled(&dir, &r.key, on)
                            {
                                report(Err(format!("Could not switch {}: {e}", r.key)));
                            }
                            changed = true;
                        }
                    }
                    // A Bambda is Java code: it is enabled where it is
                    // reviewed and trusted, in the Bambda library.
                    CheckKind::Bambda => {
                        g.add_enabled(false, egui::Checkbox::without_text(&mut on))
                            .on_disabled_hover_text(
                                "Enable or disable it in Extensions > Bambda library",
                            );
                    }
                }
                let name = RichText::new(&r.name).size(12.5);
                match &r.error {
                    Some(e) => g
                        .label(name.color(crate::theme::bad()))
                        .on_hover_text(format!("Invalid; it does not run: {e}")),
                    None => g.label(name),
                };
                g.label(RichText::new(r.kind.label()).size(12.5));
                g.label(RichText::new(&r.author).size(12.5));
                g.label(RichText::new(r.tags.join(", ")).size(12.5));
                g.horizontal(|ui| match r.kind {
                    CheckKind::BCheck => {
                        if ui.small_button("Edit").clicked()
                            && let Ok(src) = webprobe_core::bcheck_library::source(&dir, &r.key)
                        {
                            st.editing = Some((r.key.clone(), src));
                        }
                        if ui
                            .small_button("Duplicate")
                            .on_hover_text("Copy this check into a new library entry")
                            .clicked()
                            && let Ok(src) = webprobe_core::bcheck_library::source(&dir, &r.key)
                        {
                            // The copy is named "<name> - copy", Burp's naming
                            // for duplicated rules and macros, so the two rows differ.
                            let copy_name = format!("{} - copy", r.name);
                            let src = src.replacen(
                                &format!("name: \"{}\"", r.name),
                                &format!("name: \"{copy_name}\""),
                                1,
                            );
                            let res =
                                webprobe_core::bcheck_library::write_new(&dir, &copy_name, &src);
                            changed |= res.is_ok();
                            report(
                                res.map(|f| format!("Duplicated as {f}"))
                                    .map_err(|e| format!("Could not duplicate {}: {e}", r.key)),
                            );
                        }
                        if ui
                            .small_button("Export")
                            .on_hover_text("Write this check to the export path above")
                            .clicked()
                        {
                            let path = st.export_path.trim().to_string();
                            let res = if path.is_empty() {
                                Some(Err("choose an export path first".to_string()))
                            } else if crate::export_guard::may_write(
                                ui.ctx(),
                                &format!("bcheck-{}", r.key),
                                &path,
                            ) {
                                Some(
                                    webprobe_core::bcheck_library::source(&dir, &r.key)
                                        .map_err(|e| e.to_string())
                                        .and_then(|src| {
                                            std::fs::write(&path, src).map_err(|e| e.to_string())
                                        }),
                                )
                            } else {
                                None
                            };
                            if let Some(res) = res {
                                report(
                                    res.map(|()| format!("Exported {} to {path}", r.key))
                                        .map_err(|e| format!("Not exported: {e}")),
                                );
                            }
                        }
                        if ui.small_button("Delete").clicked() {
                            st.deleting.clone_from(&r.key);
                            crate::confirm::open(ui.ctx(), confirm_delete);
                        }
                    }
                    CheckKind::Bambda => {
                        if ui
                            .small_button("Open")
                            .on_hover_text("Edit, test and enable it in the Bambda library")
                            .clicked()
                        {
                            open_bambda_library = true;
                        }
                    }
                });
                g.end_row();
            }
        });
    if crate::confirm::show(ui.ctx(), confirm_delete, || crate::confirm::Confirm {
        title: "Delete BCheck".into(),
        question: format!("Delete {}?", st.deleting),
        detail: "Its file goes from the library. This cannot be undone.".into(),
        action: "Delete".into(),
    }) {
        let res = webprobe_core::bcheck_library::remove(&dir, &st.deleting);
        changed |= res.is_ok();
        if let Err(e) = res {
            report(Err(format!("Could not delete {}: {e}", st.deleting)));
        }
    }
    if rows.is_empty() && bambdas.is_empty() {
        ui.label(
            RichText::new(
                "The library is empty: Import a .bcheck file or create one with New. \
                 Bambda scan checks saved in Extensions > Bambda library are listed here too.",
            )
            .size(12.5)
            .color(theme::ink_dim()),
        );
    }
    let mut close = false;
    if let Some((file, src)) = &mut st.editing {
        ui.add_space(6.0);
        ui.label(RichText::new(format!("Editing {file}")).strong().size(12.5));
        ui.add(
            egui::TextEdit::multiline(src)
                .code_editor()
                .desired_rows(14)
                .desired_width(f32::INFINITY),
        );
        ui.horizontal(|ui| {
            if ui.button("Save").clicked() {
                let r = webprobe_core::bcheck_library::save(&dir, file, src);
                changed |= r.is_ok();
                report(
                    r.map(|()| format!("Saved {file}"))
                        .map_err(|e| format!("Not saved: {e}")),
                );
            }
            if ui.button("Close").clicked() {
                close = true;
            }
        });
        // Burp's custom scan check tester: the edited text, saved or not,
        // run once against a test request.
        ui.add_space(8.0);
        ui.label(RichText::new("Test").strong().size(12.5));
        ui.label(
            RichText::new(
                "Runs the check above against one request, as a scan would for that item. \
                 Requests go only to the request's own host and port; issues are listed here, \
                 not added to the project.",
            )
            .size(12.0)
            .color(theme::ink_dim()),
        );
        ui.add(
            egui::TextEdit::multiline(&mut st.test_request)
                .code_editor()
                .desired_rows(6)
                .desired_width(f32::INFINITY)
                .hint_text("GET / HTTP/1.1\nHost: example.com"),
        );
        let running = st
            .test_run
            .as_ref()
            .is_some_and(|r| r.report.lock().is_none());
        ui.horizontal(|ui| {
            ui.checkbox(&mut st.test_https, "HTTPS");
            if ui
                .add_enabled(
                    !running && !st.test_request.trim().is_empty(),
                    egui::Button::new("Run test"),
                )
                .clicked()
            {
                let run = TesterRun {
                    report: std::sync::Arc::new(crate::sync::Mutex::new(None)),
                    stop: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
                };
                let (shared, src, req, https) = (
                    app.shared.clone(),
                    src.clone(),
                    tester_request(&st.test_request),
                    st.test_https,
                );
                let (slot, stop) = (run.report.clone(), run.stop.clone());
                webprobe_core::util::spawn_named("bcheck-tester", move || {
                    let r = webprobe_core::scan::bcheck_checks::test_bcheck(
                        &shared, &src, &req, https, &stop,
                    );
                    *slot.lock() = Some(r);
                    shared.wake();
                });
                st.test_run = Some(run);
            }
            if running {
                if ui.button("Stop").clicked()
                    && let Some(r) = &st.test_run
                {
                    r.stop.store(true, std::sync::atomic::Ordering::SeqCst);
                }
                ui.spinner();
                ui.ctx()
                    .request_repaint_after(std::time::Duration::from_millis(200));
            }
        });
        if let Some(rep) = st.test_run.as_ref().and_then(|r| r.report.lock().clone()) {
            let section = |ui: &mut Ui, title: String| {
                ui.add_space(4.0);
                ui.label(RichText::new(title).strong().size(12.0));
            };
            section(ui, format!("Issues ({})", rep.issues.len()));
            for (name, sev, conf) in &rep.issues {
                ui.label(RichText::new(format!("{name}  ({sev}, {conf})")).size(12.0));
            }
            section(ui, format!("Requests sent ({})", rep.sent.len()));
            egui::ScrollArea::vertical()
                .id_salt("bcheck_tester_sent")
                .max_height(160.0)
                .show(ui, |ui| {
                    for (i, (req, resp)) in rep.sent.iter().enumerate() {
                        let first = |b: &[u8]| {
                            String::from_utf8_lossy(
                                b.split(|c| *c == b'\n').next().unwrap_or_default(),
                            )
                            .trim()
                            .to_string()
                        };
                        let status = resp
                            .as_deref()
                            .map_or_else(|| "no response".to_string(), first);
                        ui.label(
                            RichText::new(format!("{}. {}  ->  {status}", i + 1, first(req)))
                                .monospace()
                                .size(11.5),
                        );
                    }
                });
            section(ui, "Event log".to_string());
            for line in &rep.log {
                ui.label(RichText::new(line).size(11.5).color(theme::ink_dim()));
            }
        }
    }
    if close {
        st.editing = None;
    }
    if changed {
        webprobe_core::bcheck_library::install(&app.shared, Some(&dir));
        crate::disk_view::forget::<Vec<LibraryEntry>>(ui.ctx(), listed);
    }
    if open_bambda_library {
        app.ext.sub = BAMBDA_LIBRARY_SUB;
    }
    ui.data_mut(|d| d.insert_temp(id, st));
}

/// Extensions > Bambda library's sub-tab index.
const BAMBDA_LIBRARY_SUB: usize = 4;

/// What kind of custom scan check a library row is (#1007: Burp lists
/// BChecks and Bambda checks in one table).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CheckKind {
    BCheck,
    Bambda,
}

impl CheckKind {
    fn label(self) -> &'static str {
        match self {
            CheckKind::BCheck => "BCheck",
            CheckKind::Bambda => "Bambda",
        }
    }
}

/// One row of the Custom scan checks table.
#[derive(Clone, Debug, PartialEq)]
struct LibraryRow {
    kind: CheckKind,
    /// The BCheck's file name, or the Bambda's id.
    key: String,
    name: String,
    author: String,
    tags: Vec<String>,
    enabled: bool,
    error: Option<String>,
}

/// The table's rows: the BChecks, then the Bambda scan checks
/// (`(name, id, enabled)`), each kept when the search matches. A Bambda
/// matches on its name or on "bambda".
fn library_rows(
    bchecks: &[webprobe_core::bcheck_library::LibraryEntry],
    bambdas: &[(String, String, bool)],
    search: &str,
) -> Vec<LibraryRow> {
    let q = search.trim().to_lowercase();
    let mut rows: Vec<LibraryRow> = bchecks
        .iter()
        .filter(|r| webprobe_core::bcheck_library::matches(r, search))
        .map(|r| LibraryRow {
            kind: CheckKind::BCheck,
            key: r.file.clone(),
            name: r.name.clone(),
            author: r.author.clone(),
            tags: r.tags.clone(),
            enabled: r.enabled,
            error: r.error.clone(),
        })
        .collect();
    rows.extend(
        bambdas
            .iter()
            .filter(|(name, _, _)| {
                q.is_empty() || name.to_lowercase().contains(&q) || "bambda".contains(&q)
            })
            .map(|(name, id, on)| LibraryRow {
                kind: CheckKind::Bambda,
                key: id.clone(),
                name: name.clone(),
                author: String::new(),
                tags: Vec::new(),
                enabled: *on,
                error: None,
            }),
    );
    rows
}

/// The saved Bambda passive scan checks as `(name, id, enabled)`. Which are
/// enabled is read from the library's trust file about once a second, not
/// every frame.
fn bambda_check_states(app: &mut App, ui: &mut Ui) -> Vec<(String, String, bool)> {
    use webprobe_core::bambda_library::Store;
    app.bambdas.ensure_loaded();
    let checks: Vec<_> = (app.bambdas.scripts.iter())
        .filter(|s| s.function.is_scan_check())
        .collect();
    if checks.is_empty() {
        return Vec::new();
    }
    let id = egui::Id::unique("bambda_scan_check_states");
    let now = ui.input(|i| i.time);
    let cached: Option<(f64, Vec<bool>)> = ui.data(|d| d.get_temp(id));
    let enabled = match cached {
        Some((at, states)) if now - at < 1.0 && states.len() == checks.len() => states,
        _ => {
            let store = Store::default_store();
            let states: Vec<bool> = checks.iter().map(|c| store.is_enabled(c)).collect();
            ui.data_mut(|d| d.insert_temp(id, (now, states.clone())));
            states
        }
    };
    checks
        .into_iter()
        .zip(enabled)
        .map(|(c, on)| (c.name.clone(), c.id.clone(), on))
        .collect()
}

/// The BCheck library panel's own state (egui temp memory).
#[derive(Clone, Default)]
struct BcheckLibraryUi {
    search: String,
    import_path: String,
    /// Where a row's Export writes the check.
    export_path: String,
    /// The check a Delete asks about: its file.
    deleting: String,
    /// The check open in the editor: its file and the edited text.
    editing: Option<(String, String)>,
    /// Burp's custom scan check tester: the test request, its scheme, and
    /// the run in progress or done.
    test_request: String,
    test_https: bool,
    test_run: Option<TesterRun>,
}

/// One tester run on its own thread: the report once it finishes, and the
/// flag its Stop button sets.
#[derive(Clone)]
struct TesterRun {
    report: std::sync::Arc<
        crate::sync::Mutex<Option<webprobe_core::scan::bcheck_checks::CheckTestReport>>,
    >,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

/// The tester's request with CRLF line ends and a complete head, whatever
/// line ends the text box gave it.
fn tester_request(text: &str) -> Vec<u8> {
    let mut req = text.replace("\r\n", "\n").replace('\n', "\r\n");
    if !req.contains("\r\n\r\n") {
        let trimmed = req.trim_end_matches("\r\n").len();
        req.truncate(trimmed);
        req.push_str("\r\n\r\n");
    }
    req.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// F-21: the consent hook blocks the asking thread until the answer,
    /// and the question names the extension.
    #[test]
    fn ai_consent_blocks_until_the_ui_answers() {
        let q = AiConsent::default();
        let hook = q.hook(|| {});
        let ask = std::thread::spawn(move || hook("acme.ext"));
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(!ask.is_finished(), "the hook waits for the answer");
        let (ext, tx) = q.pending.lock().unwrap().pop_front().unwrap();
        assert_eq!(ext, "acme.ext");
        tx.send(true).unwrap();
        assert!(ask.join().unwrap());
        // No answer (the app closed) is a denial.
        let hook = q.hook(|| {});
        let ask = std::thread::spawn(move || hook("gone.ext"));
        std::thread::sleep(std::time::Duration::from_millis(50));
        q.pending.lock().unwrap().pop_front();
        assert!(!ask.join().unwrap());
    }

    /// #1753: what needs Java waits for the answer, and closing the window
    /// is a no.
    #[test]
    fn the_java_question_waits_for_its_answer() {
        let mut app = App::new(crate::net::Shared::in_memory());
        let ctx = egui::Context::default();
        let hook = app.ext.java_ask.hook(|| {});
        let pin = webprobe_core::jdk::PINS[0];
        let ask = std::thread::spawn(move || hook(&pin));
        while app.ext.java_ask.pending.lock().unwrap().is_none() {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(!ask.is_finished());
        crate::dialog::testing::frames_then_escape(&ctx, |ui| show_java_ask(&mut app, ui.ctx()));
        assert!(!ask.join().unwrap());
        assert!(app.ext.java_ask.pending.lock().unwrap().is_none());

        // Closing WebProbe is a no as well.
        let hook = app.ext.java_ask.hook(|| {});
        let ask = std::thread::spawn(move || hook(&pin));
        while app.ext.java_ask.pending.lock().unwrap().is_none() {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        app.ext.java_ask.close();
        assert!(!ask.join().unwrap());
    }

    /// The tester's text box may hold LF line ends and no blank line; the
    /// request sent is CRLF with a complete head, and a body is kept.
    #[test]
    fn tester_request_is_crlf_with_a_complete_head() {
        assert_eq!(
            tester_request("GET / HTTP/1.1\nHost: a\n"),
            b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"
        );
        assert_eq!(
            tester_request("GET / HTTP/1.1\r\nHost: a"),
            b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"
        );
        assert_eq!(
            tester_request("POST / HTTP/1.1\nHost: a\n\nx=1"),
            b"POST / HTTP/1.1\r\nHost: a\r\n\r\nx=1"
        );
    }

    /// #1007: Burp lists BChecks and Bambda checks in one table; the
    /// search covers both, and a Bambda keeps its enabled state.
    #[test]
    fn one_table_lists_bchecks_then_bambdas_and_searches_both() {
        let b = webprobe_core::bcheck_library::LibraryEntry {
            file: "leak.bcheck".into(),
            enabled: true,
            name: "Key leak".into(),
            author: "qa".into(),
            tags: vec!["xss".into()],
            error: None,
        };
        let bambdas = vec![
            ("XSS sink".to_string(), "bmb-1".to_string(), false),
            ("Server banner".to_string(), "bmb-2".to_string(), true),
        ];
        let all = library_rows(std::slice::from_ref(&b), &bambdas, "");
        assert_eq!(
            all.iter()
                .map(|r| (r.kind, r.name.as_str(), r.enabled))
                .collect::<Vec<_>>(),
            [
                (CheckKind::BCheck, "Key leak", true),
                (CheckKind::Bambda, "XSS sink", false),
                (CheckKind::Bambda, "Server banner", true),
            ]
        );
        let xss = library_rows(std::slice::from_ref(&b), &bambdas, "xss");
        assert_eq!(
            xss.iter().map(|r| r.key.as_str()).collect::<Vec<_>>(),
            ["leak.bcheck", "bmb-1"]
        );
        assert_eq!(
            library_rows(std::slice::from_ref(&b), &bambdas, "bambda").len(),
            2
        );
        assert_eq!(CheckKind::Bambda.label(), "Bambda");
    }

    /// #1005, #1006: the links are public HTTPS pages and the built-in
    /// guide is WebProbe's own API document.
    #[test]
    fn extension_doc_links_are_public_pages_and_the_guide_is_built_in() {
        assert_eq!(
            MONTOYA_JAVADOC_URL,
            "https://portswigger.github.io/burp-extensions-montoya-api/javadoc/"
        );
        assert_eq!(BAPP_STORE_URL, "https://portswigger.net/bappstore");
        assert!(
            EXTENSION_API_GUIDE.contains("JSON"),
            "the guide is the extension API document"
        );
    }

    #[test]
    fn bcheck_ui_cache_summarizes_valid_and_invalid_sources() {
        let valid = "metadata:\n language: v2-beta\n name: \"git-exposed\"\n description: \"finds .git\"\ngiven response then\n if {latest.response} matches \".git\" then\n  report issue:\n   severity: high\n   confidence: certain\n end if\n";
        let invalid = "this is not a bcheck";
        let mut cache = BcheckUiCache::default();
        cache.refresh(&[valid.to_string(), invalid.to_string()]);
        assert_eq!(cache.summaries.len(), 2);
        match &cache.summaries[0] {
            Ok((name, desc)) => {
                assert_eq!(name, "git-exposed");
                assert_eq!(desc.as_deref(), Some("finds .git"));
            }
            Err(e) => panic!("valid source summarized as error: {e}"),
        }
        match &cache.summaries[1] {
            Err(e) => assert!(e.starts_with("line "), "error carries its line: {e}"),
            Ok(_) => panic!("invalid source summarized as loaded"),
        }
        // Unchanged sources keep the cached summaries (no reparse).
        let before = format!("{:?}", cache.summaries);
        cache.refresh(&[valid.to_string(), invalid.to_string()]);
        assert_eq!(format!("{:?}", cache.summaries), before);
    }
}

#[cfg(test)]
mod add_dialog_tests {
    /// #1002: the result screen splits the kept lines into output and
    /// errors, and a failed load shows why.
    #[test]
    fn the_result_screen_splits_output_and_errors() {
        let (out, err) = super::split_streams(vec![
            "[out] loaded v2".into(),
            "[error] warn".into(),
            "stderr: boom".into(),
            "bridge: lost".into(),
        ]);
        assert_eq!(out, ["loaded v2"]);
        assert_eq!(err, ["warn", "boom", "bridge: lost"]);
        let r = super::add_result_of(Err("no class | at line 3".into()));
        assert!(!r.loaded);
        assert_eq!(r.lines().1, ["no class", "at line 3"]);
    }

    /// An installed extension's Output tab shows its printOutput lines and
    /// its Errors tab everything else, as in Burp.
    #[test]
    fn installed_output_and_errors_tabs_split_the_streams() {
        struct Lines;
        impl webprobe_core::ext_host::ProxyHooks for Lines {
            fn extension_name(&self) -> &str {
                "x"
            }
            fn errors(&self) -> Vec<String> {
                vec![
                    "[out] Loaded v1".into(),
                    "[error] bad".into(),
                    "[out] Print request: GET /".into(),
                ]
            }
        }
        assert_eq!(
            super::stream_lines(&Lines, false),
            ["Loaded v1", "Print request: GET /"]
        );
        assert_eq!(super::stream_lines(&Lines, true), ["bad"]);
    }

    /// #1002 review: the result screen reads the added instance's lines as
    /// they arrive, not a copy taken when the load finished.
    #[test]
    fn the_result_screen_follows_the_added_instance() {
        struct Lines(std::sync::Mutex<Vec<String>>);
        impl webprobe_core::ext_host::ProxyHooks for Lines {
            fn extension_name(&self) -> &str {
                "x"
            }
            fn errors(&self) -> Vec<String> {
                self.0.lock().unwrap().clone()
            }
        }
        let typed = std::sync::Arc::new(Lines(std::sync::Mutex::new(vec!["[out] v1".into()])));
        let hooks: std::sync::Arc<dyn webprobe_core::ext_host::ProxyHooks> = typed.clone();
        let live = webprobe_core::ext_store::LiveHooks(std::sync::Arc::downgrade(&hooks));
        let r = super::add_result_of(Ok(("x".into(), live)));
        assert_eq!(r.lines(), (vec!["v1".to_string()], vec![]));
        typed.0.lock().unwrap().push("[error] late".into());
        assert_eq!(
            r.lines(),
            (vec!["v1".to_string()], vec!["late".to_string()])
        );
        drop((hooks, typed));
        assert_eq!(r.lines(), (vec![], vec![]), "unloaded: nothing to follow");
    }
}

#[cfg(test)]
mod installed_table_tests {
    use webprobe_core::ext_host::{LoadedExtension, ProxyHooks};
    use webprobe_core::ext_store::{Installed, Kind};

    struct Named(String);
    impl ProxyHooks for Named {
        fn extension_name(&self) -> &str {
            &self.0
        }
    }

    /// #1003 acceptance: with five extensions, typing part of a name leaves
    /// one row; Auto-reload switched in the table is in the saved list, so
    /// it survives a restart.
    #[test]
    fn search_narrows_the_table_and_auto_reload_is_saved() {
        let names = [
            "Logger++",
            "Autorize",
            "JWT Editor",
            "Param Miner",
            "Turbo Intruder",
        ];
        let shared = webprobe_core::net::Shared::in_memory();
        webprobe_core::ext_host::with_host(&shared, |h| {
            for (i, n) in names.iter().enumerate() {
                let mut e = LoadedExtension::new(Named(n.to_string()));
                e.source = Some(Installed {
                    kind: Kind::Process,
                    source: format!("python3 ext{i}.py"),
                    ..Default::default()
                });
                h.extensions.push(e);
            }
        });
        let left: Vec<_> = names
            .iter()
            .filter(|n| super::name_matches(n, "miner"))
            .collect();
        assert_eq!(left, [&"Param Miner"]);
        assert_eq!(
            names.iter().filter(|n| super::name_matches(n, "")).count(),
            5
        );

        assert!(super::set_auto_reload(&shared, 3, true));
        let file = std::env::temp_dir().join(format!("wp-ext-list-{}.json", std::process::id()));
        webprobe_core::ext_store::save_to(&file, &webprobe_core::ext_store::current(&shared))
            .unwrap();
        let restored = webprobe_core::ext_store::load_from(&file);
        assert!(restored.known[3].auto_reload, "kept across a restart");
        assert!(!restored.known[2].auto_reload);
        let _ = std::fs::remove_file(&file);
        // A built-in extension has no file to watch.
        webprobe_core::ext_host::with_host(&shared, |h| {
            h.extensions
                .push(LoadedExtension::new(Named("built-in".into())))
        });
        assert!(!super::set_auto_reload(&shared, 5, true));
    }

    /// #1796: a switched-off extension is an ordinary row in its place, with
    /// an unticked box, and says that it does not run.
    #[test]
    fn a_switched_off_extension_is_an_ordinary_row() {
        use webprobe_core::ext_store::{self, InstalledList};
        let shared = webprobe_core::net::Shared::in_memory();
        let item = |source: &str| Installed {
            kind: Kind::Java,
            source: source.into(),
            enabled: false,
            auto_reload: true,
            ..Default::default()
        };
        let list = InstalledList {
            known: vec![item("/nonexistent/one.jar"), item("/nonexistent/two.jar")],
            ..Default::default()
        };
        ext_store::load_all_with(&shared, list.clone(), &Default::default());
        let (_keep, tick) = std::sync::mpsc::channel::<()>();
        for _ in 0..1000 {
            if !ext_store::current(&shared).loading {
                break;
            }
            let _ = tick.recv_timeout(std::time::Duration::from_millis(10));
        }
        let rows = super::installed_rows(&shared);
        let row = |index, name: &str| super::InstalledRow {
            index,
            enabled: false,
            kind: "Java".into(),
            name: name.into(),
            hooks: "Switched off, not running".into(),
            auto_reload: Some(true),
        };
        assert_eq!(rows, [row(0, "one.jar"), row(1, "two.jar")]);
        webprobe_core::ext_host::with_host(&shared, |h| assert!(h.not_loaded.is_empty()));
        assert_eq!(ext_store::current(&shared), list);
    }

    /// While the installed extensions are being started, the page says so and
    /// not that there are none.
    #[test]
    fn a_page_opened_during_the_start_does_not_say_there_are_none() {
        let shared = webprobe_core::net::Shared::in_memory();
        let mut app = crate::App::new(shared.clone());
        let mut painted = |loading: bool| -> String {
            webprobe_core::ext_host::with_host(&shared, |h| h.startup_loading = loading);
            let ctx = eframe::egui::Context::default();
            let out = ctx.run_ui(Default::default(), |ui| {
                super::extensions_installed(&mut app, ui);
            });
            let texts: Vec<String> = (out.shapes.iter())
                .filter_map(|cs| match &cs.shape {
                    eframe::egui::epaint::Shape::Text(t) => Some(t.galley.text().to_string()),
                    _ => None,
                })
                .collect();
            out.drop_without_applying_deltas();
            texts.join("\n")
        };
        let (none, starting) = (
            "No extensions installed",
            "Starting the installed extensions",
        );
        let during = painted(true);
        assert!(
            during.contains(starting) && !during.contains(none),
            "{during}"
        );
        let after = painted(false);
        assert!(after.contains(none) && !after.contains(starting), "{after}");
    }

    /// #1210: a raised event is not an error. InQL's "InQL Started" info
    /// event left a clean load with a non-empty Errors tab.
    #[test]
    fn raised_events_stay_out_of_output_and_errors() {
        let (output, errors) = super::split_streams(vec![
            "[out] loaded".into(),
            "[event info] InQL Started".into(),
            "[event error] raised, not written".into(),
            "[error] real stderr".into(),
        ]);
        assert_eq!(output, vec!["loaded".to_string()]);
        assert_eq!(errors, vec!["real stderr".to_string()]);
    }
}
