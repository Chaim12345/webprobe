//! Choosing a project: the start window shown at launch and the Project
//! menu's New / Open / Recent items (Burp's startup wizard: temporary
//! project, new project on disk, open existing, recent list).

use crate::dialog::WindowExt as _;
use eframe::egui::{self, RichText, Ui};
use webprobe_core::burp_project::ImportSummary;
use webprobe_core::project::recording;
use webprobe_core::project_files;

use crate::App;
use crate::feedback::{self, Level};
use crate::theme;

/// State of the project chooser.
#[derive(Default)]
pub struct Chooser {
    pub open: bool,
    /// Shown at launch (adds "Continue with the current project").
    pub at_start: bool,
    path: String,
    /// Burp's "Name" for a new project on disk (`newProjectNameTextBox`):
    /// with no file chosen, the file is named from it.
    name: String,
    /// A new project named here is a database (`.wpdb`) unless this is
    /// ticked (#1694).
    single_file: bool,
    checked: Option<(String, Result<project_files::Summary, String>)>,
    /// F-26 "Connect to team server" state: address and bearer token, the
    /// fetched project list, the pick, and the last connect error.
    team_addr: String,
    team_token: String,
    team_projects: Vec<(String, String, String)>,
    team_sel: Option<usize>,
    team_error: Option<String>,
}

/// Burp's file name for a new project called `name` (burp.Zb4p / Ziqt):
/// each of `/ \ ? % * : | " < >` and each run of ASCII whitespace becomes
/// `-`, and the date is put in front unless the name already starts with
/// one: "My scan" on 2026-12-09 is `2026-12-09-My-scan.burp`. WebProbe keeps
/// times in UTC, so the date is UTC.
pub fn project_file_name(name: &str, today: time::Date) -> String {
    let mut clean = String::with_capacity(name.len());
    let mut in_space = false;
    for ch in name.chars() {
        // Java's `\s`: space, tab, newline, vertical tab, form feed, return.
        if matches!(ch, ' ' | '\t' | '\n' | '\u{0b}' | '\u{0c}' | '\r') {
            if !in_space {
                clean.push('-');
            }
            in_space = true;
            continue;
        }
        in_space = false;
        clean.push(if "/\\?%*:|\"<>".contains(ch) { '-' } else { ch });
    }
    let b = name.as_bytes();
    // Burp's `^\d\d\d\d-\d\d-\d\d.*$`: Java's `.` stops at line breaks.
    let dated = b.len() >= 10
        && b[..10].iter().enumerate().all(|(i, c)| {
            if i == 4 || i == 7 {
                *c == b'-'
            } else {
                c.is_ascii_digit()
            }
        })
        && !name[10..].contains(['\n', '\r', '\u{85}', '\u{2028}', '\u{2029}']);
    if dated {
        format!("{clean}.burp")
    } else {
        format!(
            "{:04}-{:02}-{:02}-{clean}.burp",
            today.year(),
            u8::from(today.month()),
            today.day()
        )
    }
}

/// The file for a new project called `name`: a database (`.wpdb`, #1694)
/// unless `single_file`, which gives Burp's `.burp` name.
pub fn new_project_file(name: &str, today: time::Date, single_file: bool) -> String {
    let burp = project_file_name(name, today);
    if single_file {
        return burp;
    }
    format!(
        "{}.{}",
        burp.strip_suffix(".burp").unwrap_or(&burp),
        webprobe_core::project::db::EXTENSION
    )
}

/// The project WebProbe keeps in `data_dir` when none is named: the JSON
/// file an earlier version left there, or else a database, whose
/// once-a-minute save writes only what changed (#1694).
pub fn default_project_file(data_dir: &std::path::Path) -> std::path::PathBuf {
    let json = data_dir.join("webprobe-project.json");
    if json.exists() {
        return json;
    }
    data_dir.join(format!(
        "webprobe-project.{}",
        webprobe_core::project::db::EXTENSION
    ))
}

fn after_switch(app: &mut App, path: &str, what: &str) {
    app.hist.start_over();
    app.target.start_over();
    // The unit tests switch to throwaway projects in the temp folder; those
    // must not reach the user's recent list (~/.config/webprobe).
    if !cfg!(test) {
        project_files::note_used(path);
    }
    // Switching projects drops any team attach (F-26): the new project is
    // a different document than the one the server holds.
    app.proj.team = None;
    // The session now belongs to a project that loaded.
    app.proj.load_failed = false;
    app.proj.status = what.to_string();
    feedback::toast(Level::Success, format!("{what}: {path}"));
}

/// Save the session being left, when it has somewhere to go. A failed save
/// fails the switch: the current project keeps its contents and path.
/// WEBPROBE_NO_AUTOSAVE stays a deliberate opt-out and never blocks a switch.
fn save_current(app: &mut App) -> Result<(), String> {
    if std::env::var_os("WEBPROBE_NO_AUTOSAVE").is_some() {
        return Ok(());
    }
    // The session never loaded from this path: saving it over the file would
    // replace a project that could not be read (or a file we never had).
    if app.proj.load_failed {
        return Ok(());
    }
    // Attached to a team server, the server holds the project (F-26 section
    // 9): there is nothing local to save.
    if app.proj.team.is_some() {
        return Ok(());
    }
    crate::project_io::save_project(app, true)
        .map_err(|e| format!("the current project could not be saved ({e})"))
}

/// What was read off the UI thread: the project, or why it could not be
/// read. The restore at start also converts the history items there
/// (`project_io::history_entries`); Open leaves that to the switch.
type Loaded = Result<
    (
        webprobe_core::project::ProjectData,
        Option<Vec<webprobe_core::net::HistEntry>>,
    ),
    String,
>;

/// A project file being read off the UI thread.
pub struct Opening {
    pub path: String,
    result: std::sync::Arc<webprobe_core::sync::Mutex<Option<Loaded>>>,
    /// The restore at start ([`restore_at_start`]): the command line's
    /// settings to put in force once the project is in. None for Open.
    at_start: Option<StartupOverrides>,
    /// A Burp import: what it brought in, and whether it goes into the
    /// current project rather than the new file at `path`.
    burp: Option<BurpImport>,
    /// Say "Project restored" when the project is in: the restore the user
    /// asked for from the recovery prompt, not the one every start does.
    announce: bool,
    /// Open: the session was written out before this read, because it was
    /// this very file. The switch then does not save it again.
    left: bool,
    started: std::time::Instant,
}

impl Opening {
    /// This is the restore at start, not Project > Open.
    pub fn at_start(&self) -> bool {
        self.at_start.is_some()
    }
}

/// What the command line (`--config-file`) says about settings a project
/// file also holds. The command line is the later, explicit source: these
/// go over the project restored at start, in this order. Each is None when
/// no `--config-file` named it, which leaves the project's value alone.
#[derive(Clone, Default)]
pub struct StartupOverrides {
    /// Set only when a config file named `http.http2.enable_http2`.
    pub http: Option<webprobe_core::burp_config::HttpOptions>,
    pub scope: Option<webprobe_core::net::ScopeRules>,
    pub out_of_scope: Option<webprobe_core::net::OutOfScopeRequests>,
    pub timeouts: Option<webprobe_core::dns::Timeouts>,
    pub hostnames: Option<Vec<webprobe_core::dns::HostnameOverride>>,
    pub logging: Option<webprobe_core::traffic_log::TrafficLogging>,
    pub redirections: Option<webprobe_core::net::Redirections>,
    pub platform_auth: Option<webprobe_core::net::platform_auth::PlatformAuth>,
    pub tls_negotiation: Option<webprobe_core::tls::TlsNegotiation>,
}

impl StartupOverrides {
    /// Put the command line's settings over the project just restored at
    /// start, then latch the autosave signature so the restore itself is
    /// not a change to save. The one place this is done: the restore that
    /// finishes before the window exists and the one that finishes after
    /// both end here.
    ///
    /// An error is the line to print before leaving with status 1: asked to
    /// narrow TLS and unable to, WebProbe does not run wider than asked
    /// (the headless commands do the same). Nothing after it was applied.
    pub fn apply(&self, app: &mut App) -> Result<(), String> {
        use webprobe_core::net;
        if let Some(http) = &self.http {
            webprobe_core::scan_config::apply_http_options(&app.shared, http);
        }
        if let Some(scope) = self.scope.clone() {
            *app.shared.scope.lock() = scope;
        }
        if let Some(oos) = self.out_of_scope.clone() {
            net::set_out_of_scope_requests(&app.shared, oos);
        }
        if let Some(t) = self.timeouts {
            webprobe_core::dns::set_project_timeouts(t);
        }
        if let Some(rows) = self.hostnames.clone() {
            webprobe_core::dns::set_hostname_overrides(rows);
        }
        if let Some(logging) = self.logging.clone() {
            webprobe_core::traffic_log::set(&app.shared, logging);
        }
        if let Some(r) = self.redirections {
            net::set_redirections(&app.shared, r);
        }
        if let Some(a) = self.platform_auth.clone() {
            net::platform_auth::set(&app.shared, a);
        }
        if let Some(n) = self.tls_negotiation.clone() {
            net::set_tls_negotiation(&app.shared, n)
                .map_err(|e| format!("--config-file: ssl.negotiation: {e}"))?;
        }
        crate::project_io::apply_config_file_options(app);
        app.proj.autosave_sig = crate::autosave_signature(app);
        Ok(())
    }
}

/// Run `load` (the read of a project file) on a worker thread; its answer
/// goes into the returned slot. Err when no thread could be started.
fn read_in_background(
    load: impl FnOnce() -> Loaded + Send + 'static,
) -> std::io::Result<std::sync::Arc<webprobe_core::sync::Mutex<Option<Loaded>>>> {
    let result = std::sync::Arc::new(webprobe_core::sync::Mutex::new(None));
    let slot = result.clone();
    let read = move || {
        // A read that panicked still answers, so the window is not left
        // waiting for it.
        let loaded = std::panic::catch_unwind(std::panic::AssertUnwindSafe(load))
            .unwrap_or_else(|_| Err("reading the project file failed unexpectedly".to_string()));
        *slot.lock() = Some(loaded);
    };
    webprobe_core::util::try_spawn_named("project-open", read).map(|_| result)
}

/// [`open`] without holding up the window: the file is read and checked
/// on a worker thread, and [`poll_opening`] switches over when it is
/// ready. A second open while one is being read is refused.
pub fn open_in_background(app: &mut App, path: &str) -> Result<(), String> {
    refuse_while_switching(app)?;
    // A Burp project is not opened: its import is offered instead.
    if webprobe_core::burp_project::is_burp_file(std::path::Path::new(path)) {
        app.proj.burp_offer = Some(path.to_string());
        return Ok(());
    }
    if read_to_open(app, path, false) {
        return Ok(());
    }
    // No thread to read on: open on this one.
    open(app, path)
}

/// One project at a time is opened or left.
fn refuse_while_switching(app: &App) -> Result<(), String> {
    if let Some(o) = &app.proj.opening {
        return Err(format!("{} is still being opened", o.path));
    }
    if let Some(l) = &app.proj.leaving {
        return Err(format!("{} is still being closed", l.path));
    }
    Ok(())
}

/// Read and check the project at `path` for this session.
fn read_checked(
    shared: &webprobe_core::net::Shared,
    path: &std::path::Path,
) -> Result<webprobe_core::project::ProjectData, String> {
    project_files::checked_load_with(path, |path| recording::load(shared, path))
        .map(|(_, data)| data)
        .map_err(String::from)
}

/// Start the read of the project at `path` that [`poll_opening`] finishes;
/// `left`: see [`Opening`]. False when there is no thread to read on.
fn read_to_open(app: &mut App, path: &str, left: bool) -> bool {
    let (file, shared) = (std::path::PathBuf::from(path), app.shared.clone());
    let Ok(result) =
        read_in_background(move || read_checked(&shared, &file).map(|data| (data, None)))
    else {
        return false;
    };
    app.proj.status = format!("Opening {path}...");
    app.proj.opening = Some(Opening {
        path: path.to_string(),
        result,
        at_start: None,
        burp: None,
        announce: false,
        left,
        started: std::time::Instant::now(),
    });
    true
}

struct BurpImport {
    add: bool,
    summary: std::sync::Arc<webprobe_core::sync::Mutex<Option<ImportSummary>>>,
}

/// The new project file for a Burp project: beside the current project,
/// named after the .burp, never over an existing file.
fn burp_import_target(current: &str, burp: &std::path::Path, today: time::Date) -> String {
    let stem = burp.file_stem().map_or_else(
        || "burp-import".into(),
        |s| s.to_string_lossy().into_owned(),
    );
    let dir = std::path::Path::new(current)
        .parent()
        .unwrap_or_else(|| std::path::Path::new(""));
    let mut n = 1u32;
    loop {
        let name = if n == 1 {
            stem.clone()
        } else {
            format!("{stem}-{n}")
        };
        let path = dir
            .join(new_project_file(&name, today, false))
            .display()
            .to_string();
        if !taken(&path) {
            return path;
        }
        n += 1;
    }
}

/// Project > Import Burp project file: read the .burp on a worker thread.
/// With `add` false its contents are written to a new project file, which
/// [`poll_opening`] then opens; with `add` they join the current project.
/// The .burp itself is only read.
pub fn import_burp_in_background(app: &mut App, burp: &str, add: bool) -> Result<(), String> {
    refuse_while_switching(app)?;
    let file = std::path::PathBuf::from(burp);
    let path = if add {
        burp.to_string()
    } else {
        burp_import_target(
            &app.proj.path,
            &file,
            time::OffsetDateTime::now_utc().date(),
        )
    };
    let summary = std::sync::Arc::new(webprobe_core::sync::Mutex::new(None));
    let (slot, target) = (summary.clone(), path.clone());
    let shared = app.shared.clone();
    let result = read_in_background(move || {
        let (data, found) =
            webprobe_core::burp_project::import_burp_project(&file).map_err(|e| e.to_string())?;
        if !add {
            webprobe_core::project::save_new(std::path::Path::new(&target), &data)
                .map_err(|e| format!("{target} could not be created ({e})"))?;
            recording::saved_for_opening(&shared, std::path::Path::new(&target));
        }
        *slot.lock() = Some(found);
        Ok((data, None))
    })
    .map_err(|e| format!("no thread to import on: {e}"))?;
    app.proj.status = format!("Importing {burp}...");
    app.proj.opening = Some(Opening {
        path,
        result,
        at_start: None,
        burp: Some(BurpImport { add, summary }),
        announce: false,
        left: false,
        started: std::time::Instant::now(),
    });
    Ok(())
}

/// Put a finished Burp import in place and keep its summary for the dialog.
fn finish_burp_import(
    app: &mut App,
    path: &str,
    import: &BurpImport,
    loaded: Loaded,
) -> Result<(), String> {
    let (data, _) = loaded?;
    let Some(mut summary) = import.summary.lock().take() else {
        return Err("the Burp import gave no summary".into());
    };
    if import.add {
        // The same project with more in it: what is recorded into its file
        // follows the lists, so the recording goes on.
        let current = crate::project_io::project_snapshot(app);
        let merged = webprobe_core::burp_project::merge(current, data, &mut summary);
        crate::project_io::apply_project(app, &merged, true);
        app.proj.import_summary = Some(summary.lines());
        return Ok(());
    }
    let path = path.to_string();
    leave(app, Outgoing::Save, move |app| {
        arrive(app, &path, data);
        app.proj.import_summary = Some(summary.lines());
        Ok(())
    })
}

/// The restore at start (`project_io::restore_project` followed by the
/// command line's settings) without holding up the window: the file at
/// `app.proj.path` is read on a worker thread and [`poll_opening`] puts it
/// in, then `overrides` over it, when it is ready. The end state is the one
/// the restore before the window gives.
///
/// Until then the session is not that project: nothing is saved over the
/// file (`ProjectView::restoring_at_start` stops the minute autosave, the
/// save on exit and every other save), and the window shows
/// [`restoring_view`] instead of the tools, so nothing can be done to a
/// session that is about to be replaced. Unlike Open, the session being
/// left is not saved first, and a file that cannot be read keeps its bytes
/// (`load_failed`).
///
/// With no thread to read on, the restore runs here and now; an error is
/// [`StartupOverrides::apply`]'s.
pub fn restore_at_start(app: &mut App, overrides: StartupOverrides) -> Result<(), String> {
    restore_behind_window(app, overrides, false)
}

/// [`restore_at_start`] for "Restore the autosaved project" in the
/// crash-recovery prompt: the same read behind the window, and a message
/// when the project is in, since the user asked for this one.
pub fn restore_after_recovery(app: &mut App, overrides: StartupOverrides) -> Result<(), String> {
    restore_behind_window(app, overrides, true)
}

/// The crash-recovery prompt, and what its "Restore the autosaved
/// project" does: the read behind the window, as a normal start (#1694),
/// with the command line's settings over the project.
pub fn recovery_prompt(app: &mut App, ctx: &egui::Context) {
    use crate::recovery::{Answer, move_aside, prompt_window, start_temporary};
    // The crashed project was not restored, but a save by the user while the
    // prompt was up can have begun a recording at its path, which ends first.
    let done = match prompt_window(app, ctx) {
        None => return,
        Some(Answer::Restore) => {
            let overrides = app.eng.recovery_overrides.take().unwrap_or_default();
            leave(app, Outgoing::Drop, move |app| {
                restore_after_recovery(app, overrides)
            })
        }
        Some(Answer::Temporary) => leave(app, Outgoing::Drop, |app| {
            start_temporary(app);
            Ok(())
        }),
        Some(Answer::StartClean(project)) => leave(app, Outgoing::Drop, move |app| {
            move_aside(app, &project);
            Ok(())
        }),
    };
    if let Err(line) = done {
        app.proj.status = line.clone();
        feedback::toast(Level::Error, line);
    }
}

fn restore_behind_window(
    app: &mut App,
    overrides: StartupOverrides,
    announce: bool,
) -> Result<(), String> {
    let (file, shared) = (std::path::PathBuf::from(&app.proj.path), app.shared.clone());
    let Ok(result) = read_in_background(move || read_for_restore(&shared, &file)) else {
        crate::project_io::restore_project(app, !announce);
        return overrides.apply(app);
    };
    app.proj.status = format!("Opening {}...", app.proj.path);
    app.proj.opening = Some(Opening {
        path: app.proj.path.clone(),
        result,
        at_start: Some(overrides),
        burp: None,
        announce,
        left: false,
        started: std::time::Instant::now(),
    });
    Ok(())
}

/// Restore project was pressed in the Project file field for a project on the
/// save worker (`ProjectView::restore_asked`). Called every frame.
pub fn poll_restore(app: &mut App) {
    if std::mem::take(&mut app.proj.restore_asked)
        && let Err(e) = restore_open_project(app)
    {
        feedback::toast(Level::Error, e);
    }
}

/// Restore project, for a session that is recorded into its file: the file
/// is closed first, off the UI thread, and then read again behind the
/// window. It has the history up to now and the rest as last saved.
pub fn restore_open_project(app: &mut App) -> Result<(), String> {
    refuse_while_switching(app)?;
    leave(app, Outgoing::Drop, |app| {
        restore_behind_window(app, StartupOverrides::default(), true)
    })
}

/// What the worker of [`restore_at_start`] does: read the project, in the
/// words `project_io::restore_project` reports a failure in, and convert
/// its history items, which is most of the work of a large project.
fn read_for_restore(shared: &webprobe_core::net::Shared, file: &std::path::Path) -> Loaded {
    let data = recording::load(shared, file).map_err(|e| e.to_string())?;
    let history = crate::project_io::history_entries(&data);
    Ok((data, Some(history)))
}

/// Finish an [`open_in_background`] or a [`restore_at_start`] once its file
/// has been read; called every frame. Returns true while a project is still
/// being read.
pub fn poll_opening(app: &mut App) -> bool {
    let Some(opening) = &app.proj.opening else {
        return false;
    };
    let Some(loaded) = opening.result.lock().take() else {
        return true;
    };
    let Some(opening) = app.proj.opening.take() else {
        return false;
    };
    let path = opening.path;
    if let Some(overrides) = opening.at_start {
        let quiet = !opening.announce;
        if let Err(line) = finish_restore_at_start(app, &path, loaded, &overrides, quiet) {
            leave_after_failed_start(app, &line);
        }
        return false;
    }
    let done = match &opening.burp {
        Some(import) => finish_burp_import(app, &path, import, loaded),
        None if opening.left => loaded.and_then(|(data, _)| {
            // Nothing of the session since is kept, but a save in between may
            // have started a recording.
            leave(app, Outgoing::Drop, move |app| {
                arrive(app, &path, data);
                Ok(())
            })
        }),
        None => loaded.and_then(|(data, _)| switch_to(app, &path, data)),
    };
    end_switch(app, done);
    false
}

/// A switch of project went on, ended or failed.
fn end_switch(app: &mut App, done: Result<(), String>) {
    match done {
        // More of it to come: the chooser stays until then.
        Ok(()) if app.proj.leaving.is_some() || app.proj.opening.is_some() => {}
        Ok(()) => {
            app.proj.chooser.open = false;
            app.proj.chooser.checked = None;
        }
        Err(e) => {
            app.proj.status = e.clone();
            feedback::toast(Level::Error, e);
        }
    }
}

/// What becomes of the session that is left.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Outgoing {
    /// It is saved to its project, and a failed save stops the switch.
    Save,
    /// Nothing more is saved. History that was recorded already is in the
    /// file.
    Drop,
}

/// What comes after a project has been left.
type Then = Box<dyn FnOnce(&mut App) -> Result<(), String>>;

/// The project being written out and closed on the save worker, and what
/// comes after it: see [`leave`].
pub struct Leaving {
    path: String,
    result: std::sync::Arc<webprobe_core::sync::Mutex<Option<Result<(), String>>>>,
    then: Then,
    /// This is for closing the window.
    exit: bool,
    started: std::time::Instant,
}

/// How far closing the window has come.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum Exit {
    #[default]
    Open,
    /// The project is written and closed; the window goes next.
    Written(std::time::Instant),
    /// That failed and the user was told: the next request to close is
    /// followed, after one more try in `App::on_exit`.
    Failed,
}

/// Leave the session's project, then go on with `then`, which may replace the
/// session, the project path or the file. Every way out of a project goes
/// through here.
///
/// A project on the save worker (`project_io::on_save_worker`) is written and
/// closed there, while the window shows [`leaving_view`] in place of the
/// tools; [`poll_leaving`] then calls `then`, and reports a failure, after
/// which the session is as it was. Ok means that this has begun. Any other
/// project is saved here and now and `then`'s result is returned.
fn leave(
    app: &mut App,
    outgoing: Outgoing,
    then: impl FnOnce(&mut App) -> Result<(), String> + 'static,
) -> Result<(), String> {
    if let Some(l) = &app.proj.leaving {
        return Err(format!("{} is still being closed", l.path));
    }
    if !crate::project_io::on_save_worker(app, &app.proj.path) {
        if outgoing == Outgoing::Save {
            save_current(app)?;
        }
        return then(app);
    }
    if app.proj.restoring_at_start() {
        return Err(format!("{} is still being opened", app.proj.path));
    }
    let path = crate::project_io::session_path(app);
    // The cases save_current leaves alone.
    let save = outgoing == Outgoing::Save && !app.proj.load_failed && app.proj.team.is_none();
    let rest = save.then(|| crate::project_io::project_snapshot_rest(app));
    let file = std::path::PathBuf::from(&path);
    let result = std::sync::Arc::new(webprobe_core::sync::Mutex::new(None));
    let (to, answer) = (file.clone(), result.clone());
    recording::in_background(
        &app.shared,
        recording::Step::Closing,
        &file,
        move |shared| match rest {
            Some(rest) => recording::finish(shared, &to, rest),
            None => recording::stop(shared),
        },
        move |closed| *answer.lock() = Some(closed.map_err(|e| e.to_string())),
    );
    app.proj.status = format!("Closing {path}...");
    app.proj.leaving = Some(Leaving {
        path,
        result,
        then: Box::new(then),
        exit: false,
        started: std::time::Instant::now(),
    });
    Ok(())
}

/// Go on with what [`leave`] began once the project is closed; called every
/// frame. Returns true while it is not.
pub fn poll_leaving(app: &mut App) -> bool {
    let Some(leaving) = &app.proj.leaving else {
        return false;
    };
    let Some(closed) = leaving.result.lock().take() else {
        return true;
    };
    let Some(leaving) = app.proj.leaving.take() else {
        return false;
    };
    // The minute starts again: nothing is saved between this and the read
    // that may follow.
    app.proj.autosave_at = std::time::Instant::now();
    let done = match closed {
        // Nothing came of it: the session goes on in its project, which is
        // recorded into again.
        Ok(()) => (leaving.then)(app).inspect_err(|_| crate::project_io::record_again(app)),
        Err(e) => {
            if leaving.exit {
                app.proj.exit = Exit::Failed;
            }
            Err(format!("the current project could not be saved ({e})"))
        }
    };
    end_switch(app, done);
    false
}

/// The window while [`leave`] is at work.
pub fn leaving_view(app: &App, ui: &mut Ui) {
    let Some(l) = &app.proj.leaving else {
        return;
    };
    let line = format!("Writing what is left: {} s.", l.started.elapsed().as_secs());
    waiting_view(ui, recording::Step::Closing.label(), &l.path, line);
}

/// Hold a request to close the window until the project is written and
/// closed, which is done with the window up instead of in `App::on_exit`.
/// Called every frame; `asked`: the user is still being asked whether to
/// close.
pub(crate) fn hold_close(app: &mut App, ctx: &egui::Context, asked: bool) {
    if !ctx.input(|i| i.viewport().close_requested()) {
        // Written, but the window stayed after all: a project like any other.
        if let Exit::Written(at) = app.proj.exit
            && at.elapsed() > std::time::Duration::from_secs(5)
        {
            app.proj.exit = Exit::Open;
        }
        return;
    }
    if asked || app.proj.exit != Exit::Open {
        return;
    }
    if app.proj.leaving.is_some() {
        ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
        return;
    }
    let open = recording::recorded_path(&app.shared).is_some();
    let saves = crate::saves_on_exit(app) && !app.eng.suppress_autosave;
    if !crate::project_io::on_save_worker(app, &app.proj.path) || !(open || saves) {
        return;
    }
    // Held messages go on as they are, and into the history that is saved.
    webprobe_core::net::intercept_release_all(&app.shared, false);
    let outgoing = if saves {
        Outgoing::Save
    } else {
        Outgoing::Drop
    };
    let window = ctx.clone();
    let begun = leave(app, outgoing, move |app| {
        app.proj.exit = Exit::Written(std::time::Instant::now());
        window.send_viewport_cmd(egui::ViewportCommand::Close);
        Ok(())
    });
    if begun.is_ok()
        && let Some(leaving) = app.proj.leaving.as_mut()
    {
        leaving.exit = true;
        ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
    }
}

/// What [`restore_at_start`] started, now that the file has been read: the
/// project goes in (or the failed load is recorded and the file left
/// alone), then the command line's settings go over it, as they do after
/// the restore that runs before the window exists.
fn finish_restore_at_start(
    app: &mut App,
    path: &str,
    loaded: Loaded,
    overrides: &StartupOverrides,
    quiet: bool,
) -> Result<(), String> {
    // Nothing can change the project path while the restore is shown, but
    // a project read from one path is never put into a session at another.
    if app.proj.path != path {
        app.proj.status = format!("restore of {path} dropped: the project changed meanwhile");
        return Ok(());
    }
    let (data, history) = match loaded {
        Ok((data, history)) => (Ok(data), history),
        Err(e) => (Err(e), None),
    };
    crate::project_io::finish_restore(app, data.as_ref().map_err(String::as_str), history, quiet);
    overrides.apply(app)?;
    if let Ok(data) = data {
        crate::project_io::record_opened(app, data.history);
    }
    Ok(())
}

/// `--config-file`'s TLS settings could not be put in force over the
/// restored project. Before the window this prints and exits with status
/// 1; with the window up it does the same, so WebProbe never goes on with
/// wider TLS than asked. Nothing was saved since the project was read, so
/// its file is as it was, and the session marker is taken away first: this
/// is not a crash for the next start to ask about.
fn leave_after_failed_start(app: &mut App, line: &str) {
    eprintln!("{line}");
    app.shared.log(line);
    if cfg!(test) {
        app.proj.status = line.to_string();
        return;
    }
    crate::recovery::shutdown(app);
    std::process::exit(1);
}

/// The window while [`restore_at_start`] is reading the project: its path
/// and how long it has taken, in place of the tools.
pub fn restoring_view(app: &App, ui: &mut Ui) {
    let Some(o) = &app.proj.opening else {
        return;
    };
    let size = std::fs::metadata(&o.path).map(|m| m.len()).unwrap_or(0);
    let line = restoring_progress(size, o.started.elapsed());
    waiting_view(ui, "Opening project...", &o.path, line);
}

/// A window with nothing but what it waits for.
fn waiting_view(ui: &mut Ui, title: &str, path: &str, line: String) {
    let panel = egui::CentralPanel::default().frame(egui::Frame::default().fill(theme::surface()));
    panel.show(ui, |ui| {
        ui.vertical_centered(|ui| {
            ui.add_space((ui.available_height() * 0.38).max(0.0));
            ui.add(egui::Spinner::new().size(28.0));
            ui.add_space(10.0);
            ui.label(RichText::new(title).size(18.0).strong());
            ui.add_space(4.0);
            ui.monospace(path);
            ui.add_space(4.0);
            ui.label(RichText::new(line).size(12.0).color(theme::ink_dim()));
        });
    });
}

/// The progress line of [`restoring_view`].
fn restoring_progress(bytes: u64, elapsed: std::time::Duration) -> String {
    format!(
        "Reading {}: {} s. Nothing is saved over the file until it is open.",
        feedback::byte_size(bytes as usize),
        elapsed.as_secs()
    )
}

/// Open an existing project after checking it. A damaged file is refused and
/// the current session is left as it was. The destination is loaded into
/// memory before anything about the running session changes; only an open
/// that checked, saved and loaded successfully switches over. The save runs
/// before the load so that opening the file that is already current loads
/// what the save just wrote, not the older on-disk state.
pub fn open(app: &mut App, path: &str) -> Result<(), String> {
    let checked = read_checked(&app.shared, std::path::Path::new(path))?;
    switch_to(app, path, checked)
}

/// Leave the current session for the project at `path`, whose file was
/// just read as `checked`.
fn switch_to(
    app: &mut App,
    path: &str,
    checked: webprobe_core::project::ProjectData,
) -> Result<(), String> {
    let p = std::path::Path::new(path);
    // Saving the session being left can only change the file being opened
    // when they are the same file; any other project is read once.
    let current = crate::project_io::session_path(app);
    let same_file = match (std::fs::canonicalize(p), std::fs::canonicalize(&current)) {
        (Ok(a), Ok(b)) => a == b || same_inode(&a, &b),
        // The current project has no file yet: nothing to collide with.
        (Ok(_), Err(_)) if !taken(&current) => false,
        // Not resolvable: read again, as if it could be the same.
        _ => true,
    };
    let path = path.to_string();
    if !same_file {
        return leave(app, Outgoing::Save, move |app| {
            arrive(app, &path, checked);
            Ok(())
        });
    }
    drop(checked);
    let off_thread = crate::project_io::on_save_worker(app, &current);
    leave(app, Outgoing::Save, move |app| {
        if off_thread && read_to_open(app, &path, true) {
            return Ok(());
        }
        let p = std::path::Path::new(&path);
        let data = recording::load(&app.shared, p).map_err(|e| format!("{path}: {e}"))?;
        arrive(app, &path, data);
        Ok(())
    })
}

/// The session becomes the project at `path`, whose file was read as `data`;
/// the one before it has been left.
fn arrive(app: &mut App, path: &str, data: webprobe_core::project::ProjectData) {
    app.proj.path = path.to_string();
    crate::project_io::apply_project(app, &data, true);
    after_switch(app, path, "Opened project");
    crate::project_io::record_opened(app, data.history);
}

/// Two names of one file (hard links): a database project is written in
/// place, so a save through one name changes the other.
fn same_inode(a: &std::path::Path, b: &std::path::Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        matches!(
            (std::fs::metadata(a), std::fs::metadata(b)),
            (Ok(x), Ok(y)) if x.dev() == y.dev() && x.ino() == y.ino()
        )
    }
    #[cfg(not(unix))]
    {
        let _ = (a, b);
        false
    }
}

/// Something is at `path`, a dangling symlink included (a save would write
/// through it).
fn taken(path: &str) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// `path` as an absolute path with its directory resolved, for comparing two
/// spellings of one file whether or not the file exists.
fn resolved(path: &str) -> std::path::PathBuf {
    let p = std::path::Path::new(path);
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(p)
    };
    if let Ok(full) = abs.canonicalize() {
        return full;
    }
    match (abs.parent(), abs.file_name()) {
        (Some(dir), Some(name)) => dir
            .canonicalize()
            .unwrap_or_else(|_| dir.to_path_buf())
            .join(name),
        _ => abs,
    }
}

/// Start an empty project saved at `path` (or a temporary one when `None`).
/// The destination is checked and the current session saved before anything
/// is replaced; a refused path or a failed save leaves the running session
/// as it is (contents and path).
pub fn new_project(app: &mut App, path: Option<&str>) -> Result<(), String> {
    if let Some(p) = path {
        // Compared as resolved paths: "./x.json" and "x.json" are one file,
        // also when it does not exist yet.
        if resolved(p) == resolved(&crate::project_io::session_path(app)) {
            return Err(format!("{p} is the current project"));
        }
        if taken(p) {
            return Err(format!(
                "{p} already exists: open it instead, or choose another name"
            ));
        }
    }
    let path = path.map(str::to_string);
    leave(app, Outgoing::Save, move |app| {
        begin_project(app, path.as_deref())
    })
}

/// [`new_project`], with the session before it saved and its project left.
fn begin_project(app: &mut App, path: Option<&str>) -> Result<(), String> {
    // Saving the outgoing session may have created the destination (an
    // unseen alias of the current path, or another process in between).
    if let Some(p) = path
        && taken(p)
    {
        return Err(format!(
            "{p} already exists: open it instead, or choose another name"
        ));
    }
    // Claim the destination atomically before the session is replaced: if
    // another process created it since the check, this fails and nothing has
    // changed. Later saves replace this file, which is now ours.
    if let Some(p) = path {
        webprobe_core::project::save_new(
            std::path::Path::new(p),
            &webprobe_core::project::ProjectData::new_project(),
        )
        .map_err(|e| format!("{p} could not be created ({e})"))?;
    }
    let target = match path {
        Some(p) => p.to_string(),
        None => std::env::temp_dir()
            .join(format!(
                "webprobe-temporary-{}-{}.json",
                std::process::id(),
                webprobe_core::util::now_secs()
            ))
            .display()
            .to_string(),
    };
    // A new project replaces the session, unlike settings import/defaults,
    // which deliberately keep traffic and tool contents.
    crate::project_io::apply_project(
        app,
        &webprobe_core::project::ProjectData::new_project(),
        true,
    );
    app.proj.path = target.clone();
    // #642: a new project's own id, before its first save.
    webprobe_core::ext_calls::open_project_identity(&app.shared, &target, None);
    if path.is_some() {
        // The switch has happened, so a failed first save can only be
        // reported, not aborted.
        let _ = crate::project_io::save_project(app, true);
        after_switch(app, &target, "New project");
    } else {
        app.hist.start_over();
        app.target.start_over();
        app.proj.load_failed = false;
        app.proj.status = "temporary project".into();
        feedback::toast(Level::Success, "Temporary project started");
    }
    Ok(())
}

/// What the start dialog asks the app to do next.
type StartAction = Box<dyn FnOnce(&mut App) -> Result<(), String>>;

fn summary_line(s: &project_files::Summary) -> String {
    webprobe_core::util::plurals(format!(
        "{} request(s), {} issue(s), {} Repeater tab(s); saved {}; {} KB",
        s.history,
        s.issues,
        s.repeater_tabs,
        if s.saved_at > 0 {
            crate::timefmt::history_time(s.saved_at)
        } else {
            "unknown".into()
        },
        s.bytes / 1024
    ))
}

pub fn window(app: &mut App, ctx: &egui::Context) {
    if !app.proj.chooser.open {
        return;
    }
    let mut shown = true;
    let mut action: Option<StartAction> = None;
    let title = if app.proj.chooser.at_start {
        "Welcome to WebProbe"
    } else {
        "Project"
    };
    crate::dialog::window(title)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
        .show_dialog(ctx, &mut shown, |ui: &mut Ui| {
            ui.set_width(560.0);
            if app.proj.chooser.at_start {
                ui.label(RichText::new("Current project").strong());
                ui.monospace(&app.proj.path);
                if ui.button("Continue with this project").clicked() {
                    action = Some(Box::new(|_| Ok(())));
                }
                ui.separator();
            }
            if ui
                .button("Temporary project")
                .on_hover_text("Nothing is saved unless you save the project later")
                .clicked()
            {
                action = Some(Box::new(|app| new_project(app, None)));
            }
            ui.add_space(6.0);
            ui.label(
                RichText::new("New project on disk, or open an existing project file").strong(),
            );
            ui.horizontal(|ui| {
                crate::file_chooser::path_field(
                    ui,
                    "project_start",
                    &mut app.proj.chooser.path,
                    "/path/to/project.json",
                    360.0,
                    crate::file_chooser::Mode::Any,
                );
                let existing =
                    crate::file_chooser::names_a_file(ui, "project_start", &app.proj.chooser.path);
                let path = app.proj.chooser.path.trim().to_string();
                if ui
                    .add_enabled(!path.is_empty(), egui::Button::new("Check"))
                    .clicked()
                {
                    let r = project_files::check(std::path::Path::new(&path))
                        .map_err(|e| e.to_string());
                    app.proj.chooser.checked = Some((path.clone(), r));
                }
                if ui
                    .add_enabled(existing, egui::Button::new("Open"))
                    .on_disabled_hover_text("Open needs an existing project file")
                    .clicked()
                {
                    let p = path.clone();
                    action = Some(Box::new(move |app| open_in_background(app, &p)));
                }
                let name = app.proj.chooser.name.trim().to_string();
                if ui
                    .add_enabled(
                        !path.is_empty() || !name.is_empty(),
                        egui::Button::new("New"),
                    )
                    .on_disabled_hover_text("Enter a name or choose a file for the new project")
                    .clicked()
                {
                    // Burp: with no file chosen, the name gives the file.
                    let p = if path.is_empty() {
                        new_project_file(
                            &name,
                            time::OffsetDateTime::now_utc().date(),
                            app.proj.chooser.single_file,
                        )
                    } else {
                        path.clone()
                    };
                    action = Some(Box::new(move |app| new_project(app, Some(&p))));
                }
            });
            ui.horizontal(|ui| {
                ui.label("Name:");
                ui.add(
                    egui::TextEdit::singleline(&mut app.proj.chooser.name)
                        .desired_width(240.0)
                        .hint_text("name of the new project"),
                );
                let name = app.proj.chooser.name.trim();
                if !name.is_empty() && app.proj.chooser.path.trim().is_empty() {
                    ui.label(
                        RichText::new(format!(
                            "File: {}",
                            new_project_file(
                                name,
                                time::OffsetDateTime::now_utc().date(),
                                app.proj.chooser.single_file
                            )
                        ))
                        .size(12.0)
                        .color(theme::ink_dim()),
                    );
                }
            });
            ui.checkbox(
                &mut app.proj.chooser.single_file,
                "Store a project named here as a single .burp file",
            );
            ui.label(
                RichText::new(
                    "A new project is a database (.wpdb) unless that is ticked or the file is named otherwise: each save writes only the history items that changed, and the 1 GB limit of a single-file project does not apply.",
                )
                .size(12.0)
                .color(theme::ink_dim()),
            );
            if let Some(o) = &app.proj.opening {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(RichText::new(format!("Opening {}...", o.path)).size(12.0));
                });
            }
            if let Some((p, r)) = &app.proj.chooser.checked {
                let (text, colour) = match r {
                    Ok(s) => (format!("{p}: {}", summary_line(s)), theme::ink_dim()),
                    Err(e) => (e.clone(), crate::theme::bad()),
                };
                ui.label(RichText::new(text).size(12.0).color(colour));
            }
            // F-26 section 9: attach to a team server. Phase 1 is loopback
            // with a bearer token, from a clean session only (R8).
            ui.add_space(6.0);
            ui.label(RichText::new("Team server").strong());
            if let Some(team) = app.proj.team.as_ref() {
                ui.horizontal(|ui| {
                    ui.label(format!(
                        "Attached to {} project {}",
                        team.address(),
                        team.project_id()
                    ));
                    if ui.button("Disconnect").clicked() {
                        action = Some(Box::new(|app| {
                            crate::team_ui::disconnect(app);
                            Ok(())
                        }));
                    }
                });
                if !team.online() {
                    ui.label(
                        RichText::new(format!("Offline: {}", team.offline_reason()))
                            .size(12.0)
                            .color(crate::theme::bad()),
                    );
                }
                // F-26 section 7: who changed what, from the server's
                // audit log.
                ui.add_space(4.0);
                ui.label(RichText::new("Audit log").strong());
                let mut load = None;
                let mut export = false;
                if let Some(team) = app.proj.team.as_mut() {
                    ui.horizontal(|ui| {
                        ui.label("User");
                        ui.add(
                            egui::TextEdit::singleline(&mut team.audit_user).desired_width(120.0),
                        );
                        let idle = !team.audit_is_loading();
                        if ui.add_enabled(idle, egui::Button::new("Load")).clicked() {
                            load = Some(false);
                        }
                        // One bounded page at a time; older rows on demand.
                        if team.audit_has_older()
                            && ui
                                .add_enabled(idle, egui::Button::new("Load older"))
                                .clicked()
                        {
                            load = Some(true);
                        }
                        if !idle {
                            ui.spinner();
                        }
                    });
                    ui.horizontal(|ui| {
                        crate::file_chooser::path_field(
                            ui,
                            "team_export",
                            &mut team.export_path,
                            "project-with-audit.json",
                            260.0,
                            crate::file_chooser::Mode::Save,
                        );
                        export = ui
                            .button("Export with audit log")
                            .on_hover_text("Admins only: the project plus its full audit log")
                            .clicked();
                    });
                    if !team.audit_error.is_empty() {
                        ui.label(
                            RichText::new(&team.audit_error)
                                .size(12.0)
                                .color(crate::theme::bad()),
                        );
                    }
                    egui::ScrollArea::vertical()
                        .id_salt("team_audit")
                        .max_height(160.0)
                        .show(ui, |ui| {
                            egui::Grid::new("team_audit_rows")
                                .striped(crate::ui_prefs::striped())
                                .show(ui, |ui| {
                                    for h in ["#", "User", "Operation", "Item", "Value"] {
                                        ui.label(RichText::new(h).strong());
                                    }
                                    ui.end_row();
                                    for row in &team.audit_rows {
                                        for cell in row {
                                            ui.label(cell);
                                        }
                                        ui.end_row();
                                    }
                                });
                        });
                }
                if let Some(older) = load {
                    action = Some(Box::new(move |app| {
                        crate::team_ui::load_audit(app, older);
                        Ok(())
                    }));
                }
                if export {
                    action = Some(Box::new(crate::team_ui::export_with_audit));
                }
            } else {
                let clean = crate::team_ui::session_is_clean(app);
                ui.horizontal(|ui| {
                    ui.label("Address:");
                    ui.add(
                        egui::TextEdit::singleline(&mut app.proj.chooser.team_addr)
                            .desired_width(170.0)
                            .hint_text(crate::team_ui::DEFAULT_TEAM_ADDR),
                    );
                    ui.label("Token:");
                    ui.add(
                        egui::TextEdit::singleline(&mut app.proj.chooser.team_token)
                            .desired_width(140.0)
                            .password(true),
                    );
                    let have_token = !app.proj.chooser.team_token.trim().is_empty();
                    if ui
                        .add_enabled(clean && have_token, egui::Button::new("List projects"))
                        .on_disabled_hover_text(if clean {
                            "Enter the bearer token"
                        } else {
                            "Attach needs a clean session: save or close the current project"
                        })
                        .clicked()
                    {
                        let client = webprobe_teamclient::TeamClient::new(
                            crate::team_ui::team_address(&app.proj.chooser.team_addr),
                            app.proj.chooser.team_token.trim(),
                        );
                        match client.list_projects() {
                            Ok(list) => {
                                app.proj.chooser.team_projects =
                                    crate::team_ui::project_rows(&list);
                                app.proj.chooser.team_sel = None;
                                app.proj.chooser.team_error = None;
                            }
                            Err(e) => {
                                app.proj.chooser.team_projects.clear();
                                app.proj.chooser.team_error = Some(e.to_string());
                            }
                        }
                    }
                });
                for (i, (id, by, role)) in app.proj.chooser.team_projects.iter().enumerate() {
                    let picked = app.proj.chooser.team_sel == Some(i);
                    if ui
                        .selectable_label(picked, format!("{id}  (by {by}, your role: {role})"))
                        .clicked()
                    {
                        app.proj.chooser.team_sel = Some(i);
                    }
                }
                let attach = app
                    .proj
                    .chooser
                    .team_sel
                    .and_then(|i| app.proj.chooser.team_projects.get(i).map(|p| p.0.clone()));
                if let Some(e) = &app.proj.chooser.team_error {
                    ui.label(
                        RichText::new(e)
                            .size(12.0)
                            .color(crate::theme::bad()),
                    );
                }
                if ui
                    .add_enabled(attach.is_some(), egui::Button::new("Connect"))
                    .on_disabled_hover_text("List the server's projects and pick one")
                    .clicked()
                {
                    let addr = crate::team_ui::team_address(&app.proj.chooser.team_addr);
                    let tok = app.proj.chooser.team_token.trim().to_string();
                    let pid = attach.expect("the button is enabled only with a pick");
                    action = Some(Box::new(move |app| {
                        crate::team_ui::connect(app, &addr, &tok, &pid)
                    }));
                }
            }
            let recent = project_files::recent_file()
                .map(|f| project_files::load_recent(&f))
                .unwrap_or_default();
            if !recent.is_empty() {
                ui.add_space(6.0);
                ui.label(RichText::new("Recent projects").strong());
                for p in recent {
                    let exists = std::path::Path::new(&p).is_file();
                    ui.horizontal(|ui| {
                        let label = RichText::new(&p).monospace().size(12.0).color(if exists {
                            theme::ink()
                        } else {
                            theme::ink_hint()
                        });
                        if ui
                            .add_enabled(exists, egui::Button::new(label).frame(false))
                            .on_disabled_hover_text("The file is no longer there")
                            .clicked()
                        {
                            let path = p.clone();
                            action = Some(Box::new(move |app| open_in_background(app, &path)));
                        }
                    });
                }
            }
        });
    if let Some(f) = action {
        match f(app) {
            // An open still being read keeps the chooser up until it ends.
            Ok(()) if app.proj.opening.is_some() || app.proj.leaving.is_some() => {}
            Ok(()) => {
                app.proj.chooser.open = false;
                app.proj.chooser.checked = None;
            }
            Err(e) => feedback::toast(Level::Error, e),
        }
    } else if !shown {
        app.proj.chooser.open = false;
    }
}

#[cfg(test)]
mod tests {
    /// #1694: a new project is a database unless a single file is asked
    /// for, and the default project stays the JSON file when one exists.
    #[test]
    fn new_projects_default_to_the_database_form() {
        let today = time::Date::from_calendar_date(2026, time::Month::December, 9).unwrap();
        assert_eq!(
            super::new_project_file("My scan", today, false),
            "2026-12-09-My-scan.wpdb"
        );
        assert_eq!(
            super::new_project_file("My scan", today, true),
            "2026-12-09-My-scan.burp"
        );
        let dir = std::env::temp_dir().join(format!(
            "webprobe-default-project-{}-{:x}",
            std::process::id(),
            webprobe_core::util::now_millis()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(
            super::default_project_file(&dir),
            dir.join("webprobe-project.wpdb")
        );
        std::fs::write(dir.join("webprobe-project.json"), "{}").unwrap();
        assert_eq!(
            super::default_project_file(&dir),
            dir.join("webprobe-project.json")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Outputs of burp.Zb4p.Zn / Ziqt.Ze from Burp 2026.7.1 (reflection, 2026-12-09).
    #[test]
    fn new_project_files_are_named_as_burp_names_them() {
        let today = time::Date::from_calendar_date(2026, time::Month::December, 9).unwrap();
        for (name, file) in [
            ("My scan", "2026-12-09-My-scan.burp"),
            ("2026-12-09-x", "2026-12-09-x.burp"),
            (
                "a/b\\c:d*e?f\"g<h>i|j",
                "2026-12-09-a-b-c-d-e-f-g-h-i-j.burp",
            ),
            ("  lead trail  ", "2026-12-09--lead-trail-.burp"),
            ("a--b  c", "2026-12-09-a--b-c.burp"),
            ("a /\\ b", "2026-12-09-a----b.burp"),
            ("tab\there", "2026-12-09-tab-here.burp"),
            ("x\u{a0}y", "2026-12-09-x\u{a0}y.burp"),
            ("dots.and,commas;x", "2026-12-09-dots.and,commas;x.burp"),
            ("a.burp", "2026-12-09-a.burp.burp"),
        ] {
            assert_eq!(super::project_file_name(name, today), file, "{name:?}");
        }
    }

    use super::*;
    use crate::{logger, net, project, scan};

    /// Open on a worker thread: the session switches when the file has
    /// been read, a second open meanwhile is refused, and a file that
    /// cannot be read leaves the session as it was.
    #[test]
    fn a_background_open_switches_when_the_file_is_read() {
        let (mut app, dir) = session_with_traffic("bg-open");
        let other = dir.join("other.json");
        let data = project::ProjectData {
            project_id: "the-other-project".into(),
            ..Default::default()
        };
        project::save(&other, &data).unwrap();
        let before = app.proj.path.clone();

        let target = other.display().to_string();
        open_in_background(&mut app, &target).unwrap();
        assert!(open_in_background(&mut app, &target).is_err());
        assert_eq!(
            app.proj.path, before,
            "nothing switches until the read ends"
        );
        let started = std::time::Instant::now();
        while poll_opening(&mut app) {
            assert!(started.elapsed() < std::time::Duration::from_secs(30));
            std::thread::yield_now();
        }
        assert_eq!(app.proj.path, target);
        assert!(app.proj.opening.is_none() && app.shared.history.is_empty());

        let missing = dir.join("missing.json").display().to_string();
        open_in_background(&mut app, &missing).unwrap();
        while poll_opening(&mut app) {
            std::thread::yield_now();
        }
        assert_eq!(app.proj.path, target, "a failed open changes nothing");
    }

    /// A saved project with traffic, an issue, a Repeater tab and a scope
    /// rule, and the folder it is in.
    fn sample_project(name: &str) -> (String, std::path::PathBuf) {
        let (mut app, dir) = session_with_traffic(name);
        *app.shared.scope.lock() =
            net::ScopeRules::new(vec![net::ScopeRule::include("saved.example", false)]);
        let file = dir.join("sample.json");
        app.proj.path = file.display().to_string();
        crate::project_io::save_project(&mut app, true).unwrap();
        (app.proj.path.clone(), dir)
    }

    /// A fresh session about to restore `path`, as `main` builds it.
    fn starting_app(path: &str) -> App {
        let mut app = App::new(net::Shared::in_memory());
        app.proj.path = path.to_string();
        app
    }

    fn command_line_scope() -> StartupOverrides {
        StartupOverrides {
            scope: Some(net::ScopeRules::new(vec![net::ScopeRule::include(
                "command-line.example",
                false,
            )])),
            ..Default::default()
        }
    }

    fn scope_patterns(app: &App) -> Vec<String> {
        let scope = app.shared.scope.lock();
        scope.rules().iter().map(|r| r.pattern.clone()).collect()
    }

    fn finish_opening(app: &mut App) {
        let started = std::time::Instant::now();
        while poll_opening(app) {
            assert!(started.elapsed() < std::time::Duration::from_secs(30));
            std::thread::yield_now();
        }
    }

    /// The session as a save would write it, without the time of the
    /// snapshot and the CA of this test's own engine.
    fn snapshot_json(app: &mut App) -> serde_json::Value {
        let mut data = crate::project_io::project_snapshot(app);
        data.saved_at = 0;
        data.ca_fingerprint = None;
        serde_json::to_value(&data).unwrap()
    }

    /// #1694: the restore that finishes behind the window ends where the
    /// restore before the window ends: same project contents, same
    /// settings, same status, same latched autosave signature, and the
    /// command line's settings over the project's in both.
    #[test]
    fn a_restore_behind_the_window_ends_as_the_restore_before_it() {
        let (path, dir) = sample_project("start-same");

        let mut before = starting_app(&path);
        crate::project_io::restore_project(&mut before, true);
        command_line_scope().apply(&mut before).unwrap();

        let mut behind = starting_app(&path);
        restore_at_start(&mut behind, command_line_scope()).unwrap();
        assert!(behind.proj.restoring_at_start());
        finish_opening(&mut behind);

        assert!(behind.proj.opening.is_none() && !behind.proj.restoring_at_start());
        assert_eq!(
            behind.shared.history.len(),
            1,
            "the project's history is in"
        );
        assert_eq!(behind.proj.status, format!("restored {path}"));
        assert_eq!(behind.proj.status, before.proj.status);
        assert_eq!(behind.proj.load_failed, before.proj.load_failed);
        assert_eq!(behind.proj.path, before.proj.path);
        assert_eq!(behind.proj.autosave_sig, before.proj.autosave_sig);
        assert_eq!(
            behind.proj.autosave_sig,
            crate::autosave_signature(&behind),
            "the restore itself is not a change to save"
        );
        assert_eq!(behind.proj.chooser.open, before.proj.chooser.open);
        use std::sync::atomic::Ordering;
        assert_eq!(
            behind.shared.ids.next_id.load(Ordering::SeqCst),
            before.shared.ids.next_id.load(Ordering::SeqCst)
        );
        assert_eq!(
            behind.shared.scan.engine_paused.load(Ordering::SeqCst),
            before.shared.scan.engine_paused.load(Ordering::SeqCst)
        );
        assert_eq!(snapshot_json(&mut behind), snapshot_json(&mut before));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #1694: "Restore the autosaved project" in the crash-recovery prompt
    /// reads behind the window too, and the command line's settings kept
    /// for it go over the project.
    #[test]
    fn the_recovery_prompts_restore_reads_behind_the_window_with_the_command_line_over_it() {
        let (path, dir) = sample_project("start-recovery");
        let mut app = starting_app(&path);
        app.eng.recovery = Some(crate::recovery::Prompt {
            previous: crate::recovery::Marker { pid: 1, started: 0 },
            project: path.clone(),
        });
        app.eng.suppress_autosave = true;
        app.eng.recovery_overrides = Some(command_line_scope());
        assert!(app.proj.opening.is_none(), "nothing is read until asked");
        // What the Restore button does.
        let overrides = app.eng.recovery_overrides.take().unwrap_or_default();
        app.eng.recovery = None;
        restore_after_recovery(&mut app, overrides).unwrap();
        assert!(app.proj.restoring_at_start());
        finish_opening(&mut app);
        assert_eq!(app.shared.history.len(), 1, "the project is in");
        assert_eq!(scope_patterns(&app), ["command-line.example"]);
        assert_eq!(app.proj.status, format!("restored {path}"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #1694: what the command line says wins over what the project was
    /// saved with, also when the project arrives after the window.
    #[test]
    fn the_command_line_wins_over_a_project_restored_behind_the_window() {
        let (path, dir) = sample_project("start-overrides");

        // Without anything on the command line the project's scope is in.
        let mut plain = starting_app(&path);
        restore_at_start(&mut plain, StartupOverrides::default()).unwrap();
        finish_opening(&mut plain);
        assert_eq!(scope_patterns(&plain), ["saved.example"]);

        let mut app = starting_app(&path);
        // As main does before any restore: the config file's scope is in
        // force from the start, and the restore must not take it away.
        *app.shared.scope.lock() = command_line_scope().scope.unwrap();
        restore_at_start(&mut app, command_line_scope()).unwrap();
        assert_eq!(scope_patterns(&app), ["command-line.example"]);
        finish_opening(&mut app);
        assert_eq!(app.shared.history.len(), 1, "the project is in");
        assert_eq!(scope_patterns(&app), ["command-line.example"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #1694: a project that cannot be read leaves the session as it was
    /// and the file's bytes alone, says why, and is not saved over
    /// afterwards.
    #[test]
    fn a_failed_restore_behind_the_window_changes_nothing() {
        let (mut app, dir) = session_with_traffic("start-broken");
        let broken = dir.join("broken.json");
        std::fs::write(&broken, "not a project").unwrap();
        app.proj.path = broken.display().to_string();
        let session = snapshot_json(&mut app);

        restore_at_start(&mut app, command_line_scope()).unwrap();
        finish_opening(&mut app);

        assert!(app.proj.opening.is_none());
        assert!(app.proj.load_failed);
        assert!(
            app.proj.status.starts_with("restore failed: "),
            "{}",
            app.proj.status
        );
        // The same words as the restore before the window.
        let mut before = starting_app(&app.proj.path.clone());
        crate::project_io::restore_project(&mut before, true);
        assert_eq!(app.proj.status, before.proj.status);
        // The command line's settings are in force all the same, as before.
        assert_eq!(scope_patterns(&app), ["command-line.example"]);
        *app.shared.scope.lock() = net::ScopeRules::default();
        assert_eq!(snapshot_json(&mut app), session, "the session is as it was");
        assert!(!crate::should_save_on_exit(true, &app));
        crate::project_io::autosave_project(&mut app);
        webprobe_core::project::wait_for_saves();
        assert_eq!(std::fs::read_to_string(&broken).unwrap(), "not a project");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #1694: while the project is being read the session is not that
    /// project. Neither the minute autosave, a queued save, an explicit
    /// save, the save behind a project switch nor leaving writes over the
    /// file, and the autosave timer and signature wait for the project.
    #[test]
    fn nothing_is_saved_while_the_project_is_read_at_start() {
        let (path, dir) = sample_project("start-no-save");
        let on_disk = std::fs::read(&path).unwrap();
        let (mut app, _) = session_with_traffic("start-no-save-session");
        app.proj.path = path.clone();
        // A read that has not answered yet.
        let result = std::sync::Arc::new(webprobe_core::sync::Mutex::new(None));
        app.proj.opening = Some(Opening {
            path: path.clone(),
            result: result.clone(),
            at_start: Some(StartupOverrides::default()),
            burp: None,
            announce: false,
            left: false,
            started: std::time::Instant::now(),
        });
        assert!(app.proj.restoring_at_start());
        assert!(poll_opening(&mut app), "still being read");

        assert!(!crate::should_save_on_exit(true, &app));
        let sig0 = app.proj.autosave_sig;
        app.proj.autosave_at = std::time::Instant::now() - std::time::Duration::from_secs(61);
        let at0 = app.proj.autosave_at;
        crate::tick_minute_autosave(&mut app);
        assert_eq!(app.proj.autosave_sig, sig0);
        assert_eq!(app.proj.autosave_at, at0);
        crate::project_io::autosave_project(&mut app);
        assert!(crate::project_io::save_project(&mut app, true).is_err());
        assert!(crate::project_io::save_project(&mut app, false).is_err());
        // A switch saves the session being left first: refused, so the
        // session stays and the read can still finish into it.
        let other = dir.join("other.json").display().to_string();
        assert!(new_project(&mut app, Some(&other)).is_err());
        assert_eq!(app.proj.path, path);
        assert!(open_in_background(&mut app, &other).is_err());
        webprobe_core::project::wait_for_saves();
        assert_eq!(
            std::fs::read(&path).unwrap(),
            on_disk,
            "the file is as it was"
        );
        assert!(!std::path::Path::new(&other).exists());

        // The read answers: the project replaces the session and saving
        // is back.
        *result.lock() = Some(read_for_restore(&app.shared, std::path::Path::new(&path)));
        assert!(!poll_opening(&mut app));
        assert!(!app.proj.restoring_at_start() && !app.proj.load_failed);
        assert_eq!(app.proj.status, format!("restored {path}"));
        assert!(crate::should_save_on_exit(true, &app));
        crate::project_io::save_project(&mut app, true).unwrap();
        let mut t = crate::feedback::Toasts::new();
        crate::feedback::drain(&mut t);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(std::env::temp_dir().join(format!(
            "wp-project-start-{}-start-no-save-session",
            std::process::id()
        )));
    }

    /// #1694: a project read from one path never lands in a session that
    /// is at another.
    #[test]
    fn a_restore_for_another_path_is_dropped() {
        let (path, dir) = sample_project("start-moved");
        let (mut app, other_dir) = session_with_traffic("start-moved-session");
        let data = read_for_restore(&app.shared, std::path::Path::new(&path));
        let here = app.proj.path.clone();
        finish_restore_at_start(&mut app, &path, data, &StartupOverrides::default(), true).unwrap();
        assert_eq!(app.proj.path, here);
        assert!(
            app.shared
                .history
                .with_rows(|h| h.iter().any(|e| e.id == 77)),
            "the session keeps its own history"
        );
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&other_dir);
    }

    fn session_with_traffic(name: &str) -> (App, std::path::PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("wp-project-start-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut app = App::new(net::Shared::in_memory());
        app.proj.path = dir.join("original.json").display().to_string();
        app.shared.push_history(net::HistEntry {
            id: 77,
            host: "previous-project.test".into(),
            ..Default::default()
        });
        app.shared.issues.lock().push(scan::ScanIssue {
            id: 78,
            name: "previous finding".into(),
            ..Default::default()
        });
        app.log.store.lock().logger.push(logger::LogEntry {
            host: "previous-project.test".into(),
            ..Default::default()
        });
        app.shared.repeaters.lock().push(net::RepTab {
            id: 79,
            name: "previous request".into(),
            host: "previous-project.test".into(),
            port: 80,
            https: false,
            request: "GET / HTTP/1.1\r\nHost: previous-project.test\r\n\r\n".into(),
            response: None,
            result_line: String::new(),
            history: Vec::new(),
            hist_pos: 0,
            response_sources: Vec::new(),
            ws: None,
        });
        app.shared.tasks.lock().push(crate::tasks::ScanTask {
            config_name: None,
            id: 80,
            name: "previous scan".into(),
            kind: crate::tasks::TaskKind::Audit(Vec::new()),
            state: crate::tasks::TaskState::Paused,
            done: 0,
            total: Some(0),
            issues_found: 0,
            errors: 0,
            created: 0,
            finished: None,
        });
        app.log.sel = Some(1);
        app.log.store.lock().seen = 77;
        app.decoder.input = "previous secret".into();
        app.hist.sel = Some(77);
        app.shared
            .scan_cfg
            .locations
            .lock()
            .insert("previous-project.test:80/".into());
        // Tools the project file does not hold.
        app.sequencer.requests.push(net::HistEntry {
            id: 77,
            host: "previous-project.test".into(),
            ..Default::default()
        });
        app.sequencer.samples.push(b"previous-token".to_vec());
        app.ai.input = "explain the previous project's request".into();
        app.ai.messages.lock().push(webprobe_core::ai::ChatMsg {
            role: "user".into(),
            text: "previous conversation".into(),
        });
        (app, dir)
    }

    fn assert_empty_session(app: &App) {
        assert!(
            app.shared.history.snapshot().is_empty(),
            "new project inherited HTTP history"
        );
        assert!(
            app.shared.issues.lock().is_empty(),
            "new project inherited findings"
        );
        assert!(
            app.log.store.lock().logger.entries.is_empty(),
            "project inherited Logger rows"
        );
        assert!(app.shared.repeaters.lock().is_empty());
        assert!(app.shared.tasks.lock().is_empty());
        assert!(app.log.sel.is_none());
        assert_eq!(app.log.store.lock().seen, 0);
        assert!(
            app.decoder.input.is_empty(),
            "project inherited editor contents"
        );
        assert!(app.hist.sel.is_none());
        assert!(
            app.sequencer.requests.is_empty() && app.sequencer.samples.is_empty(),
            "project inherited Sequencer requests or tokens"
        );
        assert!(
            app.ai.messages.lock().is_empty() && app.ai.input.is_empty(),
            "project inherited the assistant's conversation"
        );
        assert!(app.search.results.is_empty());
        assert!(
            app.shared.scan_cfg.locations.lock().is_empty(),
            "project inherited the passive audit's location count"
        );
    }

    #[test]
    fn new_disk_project_does_not_inherit_session_data() {
        let (mut app, dir) = session_with_traffic("new-disk");
        let target = dir.join("new.json");
        new_project(&mut app, Some(target.to_str().unwrap())).unwrap();
        assert_empty_session(&app);
        let saved = project::load(&target).unwrap();
        assert!(saved.history.is_empty());
        assert!(saved.issues.is_empty());
        assert!(saved.logger.is_empty());
        assert!(saved.repeaters.is_empty());
        assert!(saved.tasks.scans.is_empty());
        let original = project::load(&dir.join("original.json")).unwrap();
        assert_eq!(
            original.history.len(),
            1,
            "previous session saved before switching"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// #642 review: the project id is saved, kept through Save as, an
    /// older file keeps its path id from its first open, and a new project
    /// gets its own id, never the outgoing project's.
    #[test]
    fn project_ids_follow_the_project_not_the_path() {
        use webprobe_core::ext_calls::project_id;
        let (mut app, dir) = session_with_traffic("project-ids");
        // An older file, saved before ids were.
        let legacy = dir.join("legacy.json");
        let old = project::ProjectData {
            saved_at: 1,
            ..Default::default()
        };
        project::save(&legacy, &old).unwrap();
        assert!(project::load(&legacy).unwrap().project_id.is_empty());
        open(&mut app, legacy.to_str().unwrap()).unwrap();
        let legacy_id = project_id(&app.shared);
        crate::project_io::save_project(&mut app, true).unwrap();
        assert_eq!(
            project::load(&legacy).unwrap().project_id,
            legacy_id,
            "migrated"
        );
        // A new project at another path: its own id, written by its first save.
        let fresh = dir.join("fresh.json");
        new_project(&mut app, Some(fresh.to_str().unwrap())).unwrap();
        let fresh_id = project_id(&app.shared);
        assert_ne!(fresh_id, legacy_id);
        assert_eq!(project::load(&fresh).unwrap().project_id, fresh_id);
        // A temporary project: another id again.
        new_project(&mut app, None).unwrap();
        assert_ne!(project_id(&app.shared), fresh_id);
        // Reopening keeps the saved id.
        open(&mut app, legacy.to_str().unwrap()).unwrap();
        assert_eq!(project_id(&app.shared), legacy_id);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn temporary_project_does_not_inherit_session_data() {
        let (mut app, dir) = session_with_traffic("new-temporary");
        new_project(&mut app, None).unwrap();
        assert_empty_session(&app);
        assert_eq!(app.proj.status, "temporary project");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn opening_empty_project_clears_previous_logger() {
        let (mut app, dir) = session_with_traffic("open-empty");
        let target = dir.join("empty.json");
        project::save(&target, &project::ProjectData::default()).unwrap();
        open(&mut app, target.to_str().unwrap()).unwrap();
        assert_empty_session(&app);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// AR-06: switching project ends what the old session was running
    /// outside the scan queue; a settings-only apply leaves it alone.
    #[test]
    fn switching_project_stops_sequencer_capture_and_discovery() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let (mut app, dir) = session_with_traffic("switch-stops");
        let arm = |app: &mut App| {
            let capture = std::sync::Arc::new(AtomicBool::new(false));
            let discovery = std::sync::Arc::new(crate::discovery::Progress::default());
            app.sequencer.live_stop = Some(capture.clone());
            app.eng.discovery.run = Some(discovery.clone());
            app.intr.win.open = true;
            (capture, discovery)
        };
        let (capture, discovery) = arm(&mut app);
        crate::project_io::apply_project(&mut app, &project::ProjectData::default(), false);
        assert!(
            !capture.load(Ordering::SeqCst),
            "settings import: capture runs on"
        );
        assert!(!discovery.stop.load(Ordering::SeqCst));
        assert!(app.intr.win.open);

        let tab = app.shared.repeaters.lock()[0].id;
        let sending = app.shared.rep.begin(tab);
        new_project(&mut app, None).unwrap();
        assert!(!app.shared.rep.is_busy(), "the Repeater send was abandoned");
        assert_ne!(
            app.shared.rep.begin(tab),
            sending + 1,
            "its late response is stale"
        );
        app.shared.rep.cancel();
        assert!(capture.load(Ordering::SeqCst), "live capture was stopped");
        assert!(
            discovery.stop.load(Ordering::SeqCst),
            "discovery was stopped"
        );
        assert!(app.sequencer.live_stop.is_none());
        assert!(!app.intr.win.open && app.intr.x.run.is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// AR-06: a scan running when the project is switched is told to stop
    /// and the switch waits for it, so it cannot report into the new one.
    #[test]
    fn switching_project_stops_a_running_scan_and_waits_for_it() {
        use std::sync::atomic::Ordering;
        let (mut app, dir) = session_with_traffic("switch-scan");
        let guard = webprobe_core::scan_run::try_claim(&app.shared.scan).expect("scanner free");
        app.shared.scan.run().stop.store(false, Ordering::SeqCst);
        let shared = app.shared.clone();
        let scan = webprobe_core::util::spawn_named("test-scan", move || {
            // A scan loop: ends when told to stop.
            while !shared.scan.run().stop.load(Ordering::SeqCst) {
                std::thread::yield_now();
            }
            drop(guard);
        });
        new_project(&mut app, None).unwrap();
        assert!(!app.shared.scan.is_busy(), "the switch waited for the scan");
        scan.join().unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A path `save` cannot write: its parent is a regular file, so the
    /// temporary file cannot be created.
    fn unsaveable_path(dir: &std::path::Path) -> String {
        let blocker = dir.join("blocker");
        std::fs::write(&blocker, b"not a directory").unwrap();
        blocker.join("original.json").display().to_string()
    }

    #[test]
    fn new_project_aborts_when_current_session_cannot_be_saved() {
        let (mut app, dir) = session_with_traffic("new-abort");
        let target = dir.join("new.json");
        app.proj.path = unsaveable_path(&dir);
        let err = new_project(&mut app, Some(target.to_str().unwrap())).unwrap_err();
        assert!(
            err.contains("could not be saved"),
            "unexpected error: {err}"
        );
        assert!(app.proj.path.ends_with("original.json"));
        assert_eq!(
            app.shared.history.snapshot().len(),
            1,
            "session contents changed after the refused switch"
        );
        assert!(!target.exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn open_aborts_when_current_session_cannot_be_saved() {
        let (mut app, dir) = session_with_traffic("open-abort");
        let target = dir.join("empty.json");
        project::save(&target, &project::ProjectData::default()).unwrap();
        app.proj.path = unsaveable_path(&dir);
        let err = open(&mut app, target.to_str().unwrap()).unwrap_err();
        assert!(
            err.contains("could not be saved"),
            "unexpected error: {err}"
        );
        assert!(app.proj.path.ends_with("original.json"));
        assert_eq!(
            app.shared.history.snapshot().len(),
            1,
            "session contents changed after the refused switch"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn new_project_refuses_existing_destination_before_saving() {
        let (mut app, dir) = session_with_traffic("new-exists");
        let target = dir.join("new.json");
        project::save(&target, &project::ProjectData::default()).unwrap();
        let err = new_project(&mut app, Some(target.to_str().unwrap())).unwrap_err();
        assert!(err.contains("already exists"), "unexpected error: {err}");
        // The refusal happens before the leaving-save: the current project
        // file was never written.
        assert!(
            !std::path::Path::new(&app.proj.path).exists(),
            "a refused switch still saved the session"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn new_project_checks_destination_before_attempting_save() {
        let (mut app, dir) = session_with_traffic("new-exists-unsaveable");
        let target = dir.join("new.json");
        project::save(&target, &project::ProjectData::default()).unwrap();
        // The current session cannot be saved, so the refusal proves the
        // destination check runs before the save attempt.
        app.proj.path = unsaveable_path(&dir);
        let err = new_project(&mut app, Some(target.to_str().unwrap())).unwrap_err();
        assert!(err.contains("already exists"), "unexpected error: {err}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn new_project_refuses_the_current_path() {
        let (mut app, dir) = session_with_traffic("new-same");
        let current = app.proj.path.clone();
        let err = new_project(&mut app, Some(&current)).unwrap_err();
        assert!(err.contains("current project"), "unexpected error: {err}");
        assert_eq!(app.shared.history.snapshot().len(), 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A file that failed to load keeps its bytes when another project is
    /// opened (the switch saves the session being left).
    #[test]
    fn switching_away_from_a_failed_load_does_not_overwrite_it() {
        let dir =
            std::env::temp_dir().join(format!("wp-project-start-failed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let broken = dir.join("broken.json");
        std::fs::write(&broken, "not a project").unwrap();
        let mut app = App::new(net::Shared::in_memory());
        app.proj.path = broken.display().to_string();
        crate::project_io::restore_project(&mut app, true);
        assert!(app.proj.load_failed, "{}", app.proj.status);
        save_current(&mut app).unwrap();
        assert_eq!(
            std::fs::read_to_string(&broken).unwrap(),
            "not a project",
            "the unreadable file is left as it was"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #1313: a restart (a fresh App restoring the project file the last one
    /// saved) brings back the selected tool tab and each open task's run
    /// state: a paused scan reopens paused, and a scan that was waiting does
    /// not come back paused.
    #[test]
    fn a_restart_opens_on_dashboard_and_restores_paused_tasks() {
        let dir = std::env::temp_dir().join(format!("wp-restart-restore-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("p.json");

        // The tasks are listed directly, not enqueued: the runner must not
        // claim one mid-test.
        let mut first = App::new(net::Shared::in_memory());
        first.proj.path = file.display().to_string();
        let task = |id: u64, name: &str, state| crate::tasks::ScanTask {
            config_name: None,
            id,
            name: name.into(),
            kind: crate::tasks::TaskKind::Crawl {
                urls: vec!["http://127.0.0.1:9/".into()],
            },
            state,
            done: 0,
            total: Some(0),
            issues_found: 0,
            errors: 0,
            created: 0,
            finished: None,
        };
        first
            .shared
            .tasks
            .lock()
            .push(task(80, "paused scan", crate::tasks::TaskState::Paused));
        first
            .shared
            .tasks
            .lock()
            .push(task(81, "waiting scan", crate::tasks::TaskState::Queued));
        first.tab = crate::nav::Tab::Repeater;
        crate::project_io::save_project(&mut first, false).unwrap();

        let mut second = App::new(net::Shared::in_memory());
        second.tab = crate::nav::Tab::Proxy;
        second.proj.path = file.display().to_string();
        crate::project_io::restore_project(&mut second, true);
        assert!(!second.proj.load_failed, "{}", second.proj.status);
        // #1313: as in Burp 2026.11.3, a reopened project opens on Dashboard,
        // whatever tab was selected when it was saved.
        assert!(
            second.tab == crate::nav::Tab::Dashboard,
            "a reopened project opens on Dashboard"
        );
        let state_of = |name: &str| {
            second
                .shared
                .tasks
                .lock()
                .iter()
                .find(|t| t.name == name)
                .map(|t| t.state)
        };
        assert_eq!(
            state_of("paused scan"),
            Some(crate::tasks::TaskState::Paused),
            "a paused scan reopens paused"
        );
        // The restore enqueues a waiting scan, so the runner may already
        // have claimed or finished it: every state but Paused proves the
        // pause landed only on the scan that was paused.
        let waiting = state_of("waiting scan");
        assert!(
            waiting.is_some() && waiting != Some(crate::tasks::TaskState::Paused),
            "a waiting scan must not come back paused, got {waiting:?}"
        );
        // Leave no crawl aimed at the dead port running past the test.
        let waiting_id = second
            .shared
            .tasks
            .lock()
            .iter()
            .find(|t| t.name == "waiting scan")
            .map(|t| t.id);
        if let Some(id) = waiting_id {
            crate::tasks::cancel(&second.shared, id);
        }
        let _ = second
            .shared
            .scan
            .wait_idle(Some(std::time::Duration::from_secs(10)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #1313: the desktop app opens every project with task execution
    /// paused, as Burp 2026.11.3 does at every start; a project saved while
    /// paused keeps its live audit switched on, and resuming runs both.
    #[test]
    fn a_project_opened_by_the_desktop_app_starts_paused() {
        use std::sync::atomic::Ordering;
        let dir = std::env::temp_dir().join(format!("wp-open-paused-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("p.json");
        let mut first = App::new(net::Shared::in_memory());
        first.proj.path = file.display().to_string();
        crate::tasks::set_task_execution_paused(&first.shared, true);
        crate::project_io::save_project(&mut first, false).unwrap();

        // Headless and tests: opening a project changes nothing.
        let mut plain = App::new(net::Shared::in_memory());
        plain.proj.path = file.display().to_string();
        crate::project_io::restore_project(&mut plain, true);
        assert!(!crate::tasks::engine_paused(&plain.shared));
        assert!(
            plain.shared.scan_cfg.enabled.load(Ordering::SeqCst),
            "saved while paused, the live audit is still on"
        );

        let mut desktop = App::new(net::Shared::in_memory());
        crate::tasks::set_pause_on_open(&desktop.shared, true);
        desktop.proj.path = file.display().to_string();
        crate::project_io::restore_project(&mut desktop, true);
        assert!(crate::tasks::engine_paused(&desktop.shared));
        assert!(!desktop.shared.scan_cfg.enabled.load(Ordering::SeqCst));
        crate::tasks::set_task_execution_paused(&desktop.shared, false);
        assert!(!crate::tasks::engine_paused(&desktop.shared));
        assert!(desktop.shared.scan_cfg.enabled.load(Ordering::SeqCst));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
