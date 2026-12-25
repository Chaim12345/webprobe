//! L-02 Engagement tools on the Target site map, plus the UI state bundle for
//! this area's dialogs (report, content discovery, crash recovery, Logger
//! export).
//!
//! Burp's site map context menu (burp.Zeem.Zm, action ids dispatched in
//! burp.Zbb3) has an "Engagement tools" submenu in this order: Search (525824),
//! Find comments (526080, window burp.Zr88, Zsxj.COMMENT), Find scripts
//! (526336, burp.Zr81, Zsxj.SCRIPT), Find references (133376, burp.Zr82
//! "References to ..."), Analyze target (526592, burp.Zr8r), Discover content
//! (133632, burp.Zg7e / Zrf3), Schedule task (133888), Simulate manual testing
//! (527104). "Copy URLs in this host" / "Copy URLs in this branch" sit in the
//! main menu (burp.Zxut). The functions here operate on stored history only:
//! nothing is sent.

pub(crate) use crate::site_index::{origin_of, site_entries, url_of};

use crate::dialog::WindowExt as _;
use eframe::egui;

use std::collections::BTreeSet;

use crate::item_commands::{Wanted, after};
use crate::net::{HistEntry, HistRow, Shared};
use crate::site_map::MapNode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use webprobe_core::history::{ProxyHistory, Row, Which};
use webprobe_core::steady::aside;

/// Everything this area keeps between frames. One field on `App` (`eng`).
#[derive(Default)]
pub struct State {
    pub report: crate::report::ReportDialog,
    /// Loaded on first report.
    pub kb: Option<Arc<crate::report::KnowledgeBase>>,
    /// The report being written.
    pub report_job: crate::background_job::Job<crate::report::Written>,
    pub find: Option<FindResults>,
    /// "Guess parameters" or "Scan ports" running in the background.
    pub job: Option<ToolJob>,
    pub discovery: crate::discovery::DiscoveryUi,
    /// Engagement tools > Schedule task: the window and the schedule.
    pub schedule: crate::schedule::ScheduleUi,
    /// "Compare site maps" wizard and results.
    pub compare: crate::sitemap_compare_ui::CompareUi,
    pub recovery: Option<crate::recovery::Prompt>,
    /// The command line's settings, kept while the recovery prompt is up
    /// so "Restore the autosaved project" puts them over the project as a
    /// normal start does.
    pub recovery_overrides: Option<crate::project_start::StartupOverrides>,
    /// Quiet (auto)saves are held back while the recovery prompt is open, so
    /// the crashed project is not overwritten before the user decides.
    pub suppress_autosave: bool,
    /// Session-marker file written at startup and removed on clean exit.
    pub marker: Option<std::path::PathBuf>,
    /// Logger "Export as CSV" target path.
    pub log_export_path: String,
    /// "Create an issue" / "Add to an issue" (Record an issue submenu).
    pub manual_issue: crate::manual_issue_ui::State,
    /// Engagement tools > Analyze target.
    pub analyze: crate::target_analysis_ui::State,
    /// "Guess parameters" on one request (history, Repeater).
    pub guess: crate::param_guess_ui::State,
    /// "Smuggling probe" on one request (history, Repeater, site map).
    pub smuggling: crate::smuggling_probe_ui::State,
    /// Engagement tools > GraphQL operations.
    pub graphql: crate::graphql_ui::State,
    /// Engagement tools > List IIS short names.
    pub short_names: crate::short_names_ui::State,
    /// Engagement tools > Find sensitive data.
    pub sensitive: crate::sensitive_ui::State,
}

/// (URL, text) rows of the Find results window.
pub type Rows = Vec<(String, String)>;

/// A site-map tool running in the background ("Guess parameters", "Scan
/// ports"); its rows land in the Find results window when it ends.
pub struct ToolJob {
    /// Window title while running, e.g. "Guessing parameters on ...".
    pub running: String,
    pub title: String,
    pub column: &'static str,
    pub stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    pub out: std::sync::Arc<crate::sync::Mutex<Option<Rows>>>,
}

/// The first row of a run that the server or a cap ended, so that a short
/// list is not taken for the whole of it.
fn stopped_early(url: &str, why: Option<&str>) -> Option<(String, String)> {
    why.map(|why| (url.to_string(), format!("Stopped early: {why}")))
}

impl ToolJob {
    fn start(
        running: String,
        title: String,
        column: &'static str,
        work: impl FnOnce(&std::sync::atomic::AtomicBool) -> Vec<(String, String)> + Send + 'static,
    ) -> Self {
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let out = std::sync::Arc::new(crate::sync::Mutex::new(None));
        let (s, o) = (stop.clone(), out.clone());
        webprobe_core::util::spawn_contained("site-map-tool", move || {
            let rows = work(&s);
            *o.lock() = Some(rows);
        });
        Self {
            running,
            title,
            column,
            stop,
            out,
        }
    }

    /// One of the menu's searches of what was captured; nothing is sent.
    pub fn find(shared: &Arc<Shared>, find: Find, origin: &str, branch: &str) -> Self {
        let (title, column) = match find {
            Find::Comments => (format!("Comments search | {origin}{branch}"), "Comment"),
            Find::Scripts => (format!("Scripts search | {origin}{branch}"), "Script"),
            Find::References => (format!("References to {origin}{branch}"), "Reference"),
            Find::Secrets => (format!("Endpoints and secrets | {origin}"), "Finding"),
            Find::Technologies => (format!("Technologies | {origin}"), "Technology"),
        };
        let shared = shared.clone();
        let (origin, branch) = (origin.to_string(), branch.to_string());
        Self::start(
            format!("Reading the captured responses of {origin}"),
            title,
            column,
            move |stop| {
                // Any site's page can refer to the branch; the other searches
                // read the site's own.
                let entries = site_entries(&shared, |e| {
                    find == Find::References || crate::net::history_host_is(e, &origin)
                });
                find.rows(&entries, &origin, &branch, stop)
            },
        )
    }

    /// Hidden parameter discovery (x8 / Param Miner style) on `url`.
    pub fn guess_params(shared: std::sync::Arc<crate::net::Shared>, url: String) -> Option<Self> {
        use webprobe_core::param_discovery as pd;
        let (origin, base) = pd::request_for_url(&url)?;
        let u = url.clone();
        Some(Self::start(
            format!("Guessing parameters on {url}"),
            format!("Guessed parameters | {url}"),
            "Parameter",
            move |stop| {
                // Names already seen on this host first, then the word list.
                let host = webprobe_core::discovery::parse_origin(&origin)
                    .map(|o| o.1)
                    .unwrap_or_default();
                let on_host = |e: &Row| e.host().eq_ignore_ascii_case(&host);
                let seen = shared.history.select(Which::All, on_host);
                let mut words = pd::observed_names(&seen, &host);
                words.extend(pd::default_param_words().iter().map(|w| w.to_string()));
                let cfg = pd::ParamConfig {
                    words,
                    ..Default::default()
                };
                match pd::run_on(shared, &origin, &base, &cfg, stop) {
                    Ok(run) if run.hits.is_empty() => vec![(
                        u,
                        format!(
                            "No hidden parameters found ({} requests){}.",
                            run.sent,
                            aside(run.stopped.as_deref(), run.failed)
                        ),
                    )],
                    Ok(run) => stopped_early(&u, run.stopped.as_deref())
                        .into_iter()
                        .chain(run.hits.iter().map(|h| {
                            let sep = if u.contains('?') { '&' } else { '?' };
                            (
                                format!("{u}{sep}{}=", h.name),
                                format!(
                                    "{} ({})\n\n{}",
                                    h.name,
                                    h.reason,
                                    String::from_utf8_lossy(&h.response)
                                ),
                            )
                        }))
                        .collect(),
                    Err(e) => vec![(u, e.to_string())],
                }
            },
        ))
    }

    /// Virtual-host discovery (gobuster vhost style) on `origin`'s server.
    pub fn discover_vhosts(shared: std::sync::Arc<crate::net::Shared>, origin: &str) -> Self {
        use webprobe_core::vhost_discovery as vd;
        let url = format!("{}/", origin.trim_end_matches('/'));
        let u = url.clone();
        Self::start(
            format!("Discovering virtual hosts on {origin}"),
            format!("Virtual hosts | {origin}"),
            "Answer",
            move |stop| {
                let cfg = vd::VhostConfig {
                    words: vd::default_vhost_words()
                        .iter()
                        .map(|s| s.to_string())
                        .collect(),
                    ..Default::default()
                };
                match vd::run_on(shared, &u, cfg, stop) {
                    Ok(run) if run.found.is_empty() => vec![(
                        u.clone(),
                        format!(
                            "No other virtual hosts found ({} requests){}.",
                            run.sent,
                            aside(run.stopped.as_deref(), run.failed)
                        ),
                    )],
                    Ok(run) => stopped_early(&u, run.stopped.as_deref())
                        .into_iter()
                        .chain(run.found.iter().map(|v| {
                            (
                                v.host.clone(),
                                format!(
                                    "{} {} bytes{}\n\n{}",
                                    v.status,
                                    v.length,
                                    v.location
                                        .as_ref()
                                        .map(|l| format!(" -> {l}"))
                                        .unwrap_or_default(),
                                    String::from_utf8_lossy(&v.response)
                                ),
                            )
                        }))
                        .collect(),
                    Err(e) => vec![(u.clone(), e.to_string())],
                }
            },
        )
    }

    /// 401/403 bypass testing (403 Bypasser style) on `url`.
    pub fn bypass_forbidden(shared: std::sync::Arc<crate::net::Shared>, url: String) -> Self {
        use webprobe_core::forbidden_bypass as fb;
        let u = url.clone();
        Self::start(
            format!("Trying 403 bypasses on {url}"),
            format!("403 bypasses | {url}"),
            "Answer",
            move |stop| match fb::run_on(shared, &u, &[], false, stop) {
                Ok(run) if run.found.is_empty() => vec![(
                    u.clone(),
                    format!(
                        "No bypass of the {} answer found ({} requests).",
                        run.baseline_status, run.sent
                    ),
                )],
                Ok(run) => run
                    .found
                    .iter()
                    .map(|b| {
                        (
                            format!("{u} [{}]", b.technique),
                            format!(
                                "{} {} bytes via {}\n\n{}\n\n{}",
                                b.status,
                                b.length,
                                b.technique,
                                String::from_utf8_lossy(&b.request),
                                String::from_utf8_lossy(&b.response)
                            ),
                        )
                    })
                    .collect(),
                Err(e) => vec![(u.clone(), e.to_string())],
            },
        )
    }

    /// Passive subdomain enumeration (subfinder / httpx style) of the
    /// domain of `origin`'s host.
    pub fn find_subdomains(shared: std::sync::Arc<crate::net::Shared>, origin: &str) -> Self {
        use webprobe_core::subdomains as sd;
        let host = webprobe_core::port_scan::host_of(origin);
        let domain = webprobe_core::vhost_discovery::domain_of(&host).unwrap_or(host);
        let d = domain.clone();
        Self::start(
            format!("Finding subdomains of {domain} (asks Cert Spotter and crt.sh)"),
            format!("Subdomains | {domain}"),
            "Answer",
            move |stop| {
                let scope = shared.clone();
                let in_scope = |url: &str| scope.scope.lock().admits_found(url);
                let cfg = sd::SubdomainConfig::default();
                match sd::run_on(shared, &d, &cfg, &in_scope, stop) {
                    Ok(run) => {
                        let mut rows: Rows = run
                            .found
                            .iter()
                            .map(|s| {
                                (
                                    s.url.clone().unwrap_or_else(|| s.name.clone()),
                                    format!(
                                        "{} {} {}\n\nAddresses: {}",
                                        s.name,
                                        s.status
                                            .map(|x| x.to_string())
                                            .unwrap_or_else(|| "-".into()),
                                        if s.out_of_scope {
                                            "not probed: out of scope".to_string()
                                        } else {
                                            s.title.clone().unwrap_or_default()
                                        },
                                        s.addresses.join(", ")
                                    ),
                                )
                            })
                            .collect();
                        rows.insert(
                            0,
                            (d.clone(), format!("Sources: {}", run.sources.join(", "))),
                        );
                        rows
                    }
                    Err(e) => vec![(d.clone(), e.to_string())],
                }
            },
        )
    }

    /// Recon of one site: technologies, endpoints and secrets in its page
    /// and scripts, and a quick content pass.
    pub fn recon_site(shared: std::sync::Arc<crate::net::Shared>, origin: &str) -> Self {
        use webprobe_core::recon as rc;
        let url = format!("{}/", origin.trim_end_matches('/'));
        let u = url.clone();
        Self::start(
            format!("Recon of {url}"),
            format!("Recon | {url}"),
            "Finding",
            move |stop| {
                let cfg = rc::ReconConfig {
                    discover: true,
                    ..Default::default()
                };
                let scope = shared.clone();
                let in_scope = |url: &str| scope.scope.lock().admits_found(url);
                match rc::run_on(shared, &u, &cfg, &in_scope, stop) {
                    Ok(r) => {
                        let mut rows: Rows = Vec::new();
                        for h in &r.hosts {
                            rows.push((
                                h.url.clone(),
                                format!(
                                    "{} {}",
                                    h.status.map_or("-".to_string(), |s| s.to_string()),
                                    h.title.clone().unwrap_or_default()
                                ),
                            ));
                            for t in &h.technologies {
                                rows.push((
                                    h.url.clone(),
                                    format!(
                                        "Technology: {}{} ({})",
                                        t.name,
                                        t.version
                                            .as_ref()
                                            .map(|v| format!(" {v}"))
                                            .unwrap_or_default(),
                                        t.evidence
                                    ),
                                ));
                            }
                            for e in &h.endpoints {
                                rows.push((h.url.clone(), format!("Endpoint: {e}")));
                            }
                            for x in &h.secrets {
                                rows.push((
                                    x.source.clone(),
                                    format!("Secret: {} {}", x.kind, x.masked),
                                ));
                            }
                            for c in &h.content {
                                rows.push((h.url.clone(), format!("Content: {c}")));
                            }
                            if h.scripts_out_of_scope > 0 {
                                rows.push((
                                    h.url.clone(),
                                    format!(
                                        "Scripts not read, out of scope: {}",
                                        h.scripts_out_of_scope
                                    ),
                                ));
                            }
                        }
                        if rows.is_empty() {
                            let why = if r.out_of_scope > 0 {
                                "Not requested: out of scope."
                            } else {
                                "No answer from the site."
                            };
                            rows.push((u.clone(), why.into()));
                        }
                        rows
                    }
                    Err(e) => vec![(u.clone(), e.to_string())],
                }
            },
        )
    }

    /// TCP port scan (RustScan style) of `origin`'s host.
    pub fn scan_ports(shared: std::sync::Arc<crate::net::Shared>, origin: &str) -> Self {
        use webprobe_core::port_scan as ps;
        let host = ps::host_of(origin);
        let h = host.clone();
        Self::start(
            format!("Scanning ports on {host}"),
            format!("Open ports | {host}"),
            "Service",
            move |stop| match ps::run_on(shared, &h, &ps::PortScanConfig::default(), stop) {
                Ok(run) if run.open.is_empty() => vec![(
                    h.clone(),
                    format!("No open ports among {} tried ({}).", run.tried, run.addr),
                )],
                Ok(run) => run
                    .open
                    .iter()
                    .map(|p| {
                        (
                            p.url.clone().unwrap_or_else(|| format!("{h}:{}", p.port)),
                            format!("{}/tcp {} {}", p.port, p.service, p.banner),
                        )
                    })
                    .collect(),
                Err(e) => vec![(h.clone(), e.to_string())],
            },
        )
    }
}

/// What the site map menu looks for in the captured responses.
#[derive(Clone, Copy, PartialEq)]
pub enum Find {
    Comments,
    Scripts,
    References,
    Secrets,
    Technologies,
}

impl Find {
    /// The rows for the Find results window, as far as it got when `stop`
    /// is set. Every response is unpacked for it, so not on the UI thread.
    pub fn rows(self, entries: &[HistRow], origin: &str, branch: &str, stop: &AtomicBool) -> Rows {
        match self {
            Find::Comments => find_in_branch(entries, origin, branch, false, stop),
            Find::Scripts => find_in_branch(entries, origin, branch, true, stop),
            Find::References => find_references(entries, origin, branch, stop),
            Find::Secrets => {
                let r = webprobe_core::js_recon::from_history(entries, origin, stop);
                let mut rows: Rows = r
                    .secrets
                    .iter()
                    .map(|s| {
                        (
                            s.source.clone(),
                            format!("Secret: {}  {}", s.kind, s.masked),
                        )
                    })
                    .collect();
                rows.extend(r.endpoints.iter().map(|e| {
                    (
                        e.sources
                            .first()
                            .cloned()
                            .unwrap_or_else(|| origin.to_string()),
                        format!(
                            "Endpoint: {}\n\nSeen in:\n{}",
                            e.value,
                            e.sources.join("\n")
                        ),
                    )
                }));
                if rows.is_empty() {
                    rows.push((
                        origin.to_string(),
                        "No endpoints or secrets found in this host's captured responses.".into(),
                    ));
                }
                rows
            }
            Find::Technologies => {
                let found = webprobe_core::tech_detect::from_history(entries, origin, stop);
                let mut rows: Rows = found
                    .iter()
                    .map(|t| {
                        (
                            t.urls
                                .first()
                                .cloned()
                                .unwrap_or_else(|| origin.to_string()),
                            format!(
                                "{}{} ({})\n\n{}\n\nSeen on:\n{}",
                                t.name,
                                t.version
                                    .as_ref()
                                    .map(|v| format!(" {v}"))
                                    .unwrap_or_default(),
                                t.category,
                                t.evidence,
                                t.urls.join("\n")
                            ),
                        )
                    })
                    .collect();
                if rows.is_empty() {
                    rows.push((
                        origin.to_string(),
                        "No technologies recognised in this host's captured responses.".into(),
                    ));
                }
                rows
            }
        }
    }
}

/// "Passively scan this host / branch": every check reads the stored
/// messages, so it runs on a worker. It ends early when the project is
/// replaced: its issues are not the new project's.
pub(crate) fn passive_scan(shared: Arc<Shared>, entries: Vec<HistRow>) {
    let loads = shared.history.loads();
    webprobe_core::util::spawn_contained("passive-scan", move || {
        passive_scan_here(&shared, &entries, loads);
    });
}

fn passive_scan_here(shared: &Shared, entries: &[HistRow], loads: u64) {
    if passive_check_rows(shared, entries, loads) {
        let n = entries.len();
        crate::feedback::toast(
            crate::feedback::Level::Success,
            webprobe_core::util::plurals(format!("Passive scan of {n} item(s) done")),
        );
        shared.wake();
    }
}

/// "Scan" and its kin on the branch `prefix` of `origin`: its items are read
/// from the project on a worker (#1875).
fn scan_branch(shared: &Arc<Shared>, origin: &str, prefix: &str, active: bool) {
    let (shared, loads) = (shared.clone(), shared.history.loads());
    let (origin, prefix) = (origin.to_string(), prefix.to_string());
    webprobe_core::util::spawn_contained("scan-branch", move || {
        let entries = site_entries(&shared, |e| is_in_branch(e, &origin, &prefix));
        if shared.history.loads() != loads {
            return;
        }
        let n = entries.len();
        let started = if active { "Active" } else { "Passive" };
        crate::feedback::toast(
            crate::feedback::Level::Info,
            webprobe_core::util::plurals(format!("{started} scan of {n} item(s) started")),
        );
        shared.wake();
        if active {
            let entries = entries.iter().map(|e| (**e).clone()).collect();
            crate::scan::audit_entries(shared, entries);
        } else {
            passive_scan_here(&shared, &entries, loads);
        }
    });
}

/// False when the history became another one (`loads` was its count).
fn passive_check_rows(shared: &Shared, entries: &[HistRow], loads: u64) -> bool {
    for e in entries {
        let issues = crate::scan::passive_check_for(shared, e);
        if shared.history.loads() != loads {
            return false;
        }
        if !issues.is_empty() {
            crate::scan::add_passive_issues(shared, issues);
            shared.wake();
        }
    }
    true
}

/// The running site-map tool: a small window with a Stop button, replaced
/// by the Find results window when it ends.
fn tool_job_window(app: &mut crate::App, ctx: &egui::Context) {
    let Some(job) = app.eng.job.as_ref() else {
        return;
    };
    let done = job.out.lock().take();
    if let Some(rows) = done {
        let (title, column) = (job.title.clone(), job.column);
        app.eng.job = None;
        app.eng.find = Some(FindResults {
            title,
            column,
            rows,
            sel: None,
        });
        return;
    }
    let mut stop = false;
    // A running job: it goes away when the job ends or Stop is clicked,
    // not on Escape.
    crate::dialog::window("Site map tool")
        .default_pos(crate::theme::window_pos(ctx))
        .id(egui::Id::unique("engagement_tool_job"))
        .resizable(false)
        .show_required(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(&job.running);
            });
            stop = ui.button("Stop").clicked();
        });
    if stop {
        job.stop.store(true, std::sync::atomic::Ordering::SeqCst);
    }
    ctx.request_repaint_after(std::time::Duration::from_millis(200));
}

/// A Find comments / Find scripts / Find references result window.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FindResults {
    pub title: String,
    pub column: &'static str,
    /// (URL, matched text)
    pub rows: Vec<(String, String)>,
    pub sel: Option<usize>,
}

/// Items in the branch `prefix` of `origin` (an empty prefix or "/" = the
/// whole host).
pub fn in_branch<'a>(
    entries: &'a [impl std::borrow::Borrow<HistEntry>],
    origin: &str,
    prefix: &str,
) -> Vec<&'a HistEntry> {
    entries
        .iter()
        .map(|e| e.borrow())
        .filter(|e| is_in_branch(e, origin, prefix))
        .collect()
}

/// "Copy URLs in this host / branch": every requested item plus every
/// unrequested link the passive crawl found, deduplicated and sorted.
pub fn urls_in_branch(
    entries: &[impl std::borrow::Borrow<HistEntry>],
    links: &[(String, String)],
    origin: &str,
    prefix: &str,
) -> Vec<String> {
    let mut set: BTreeSet<String> = in_branch(entries, origin, prefix)
        .into_iter()
        .map(url_of)
        .collect();
    for (o, p) in links {
        if o == origin && webprobe_core::sitemap_compare::path_in_branch(p, prefix) {
            set.insert(format!("{o}{p}"));
        }
    }
    set.into_iter().collect()
}

/// Decoded response: (lower-case content type, body text).
pub fn response_text(resp: &[u8]) -> (String, String) {
    let norm = crate::codec::normalize_response(resp);
    let parts = crate::util::parse_http(&norm);
    let ct = crate::util::get_header(&parts.headers, "Content-Type")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let body = &norm[parts.head_len.min(norm.len())..];
    (ct, String::from_utf8_lossy(body).into_owned())
}

fn is_script(ct: &str, path: &str) -> bool {
    let p = path.split('?').next().unwrap_or("").to_ascii_lowercase();
    ct.contains("javascript")
        || ct.contains("ecmascript")
        || p.ends_with(".js")
        || p.ends_with(".mjs")
}

fn is_html(ct: &str, body: &str) -> bool {
    ct.contains("html")
        || ct.contains("xml")
        || (ct.is_empty() && body.trim_start().starts_with('<'))
}

/// `//` and `/* */` comments in JavaScript source. String and template
/// literals are skipped, so `"http://x"` is not a comment.
pub fn js_comments(src: &str) -> Vec<String> {
    let b = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            q @ (b'"' | b'\'' | b'`') => {
                i += 1;
                while i < b.len() && b[i] != q {
                    if b[i] == b'\\' {
                        i += 1;
                    } else if q != b'`' && b[i] == b'\n' {
                        break;
                    }
                    i += 1;
                }
                i += 1;
            }
            b'/' if b.get(i + 1) == Some(&b'/') => {
                let end = src[i..].find('\n').map(|n| i + n).unwrap_or(b.len());
                let c = src[i..end].trim_end();
                if c.len() > 2 {
                    out.push(c.to_string());
                }
                i = end;
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                let end = src[i + 2..]
                    .find("*/")
                    .map(|n| i + 2 + n + 2)
                    .unwrap_or(b.len());
                out.push(src[i..end].to_string());
                i = end;
            }
            _ => i += 1,
        }
    }
    out
}

/// Inline `<script>` bodies and `src` references of an HTML document:
/// (src attribute if any, inline text).
fn script_blocks(html: &str) -> Vec<(Option<String>, String)> {
    let lower = html.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut pos = 0;
    while let Some(at) = lower[pos..].find("<script") {
        let start = pos + at;
        let Some(gt) = lower[start..].find('>') else {
            break;
        };
        let tag = &html[start..start + gt + 1];
        let body_start = start + gt + 1;
        let body_end = lower[body_start..]
            .find("</script")
            .map(|n| body_start + n)
            .unwrap_or(html.len());
        let src = attr_value(tag, "src");
        out.push((src, html[body_start..body_end].to_string()));
        pos = body_end.max(body_start);
        if pos >= html.len() {
            break;
        }
    }
    out
}

/// Value of attribute `name` in a start tag (quoted or bare).
fn attr_value(tag: &str, name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let mut from = 0;
    while let Some(at) = lower[from..].find(name) {
        let i = from + at;
        from = i + name.len();
        let before_ok = i > 0 && lower.as_bytes()[i - 1].is_ascii_whitespace();
        let rest = lower[from..].trim_start();
        if !before_ok || !rest.starts_with('=') {
            continue;
        }
        let vstart = tag.len() - rest.len() + 1;
        let v = tag[vstart..].trim_start();
        return Some(match v.chars().next() {
            Some(q @ ('"' | '\'')) => v[1..].split(q).next().unwrap_or("").to_string(),
            _ => v
                .split(|c: char| c.is_whitespace() || c == '>')
                .next()
                .unwrap_or("")
                .to_string(),
        });
    }
    None
}

/// Find comments: HTML `<!-- -->` comments and the comments inside inline
/// scripts of HTML responses, and `//` / `/* */` comments of script responses.
pub fn find_comments(ct: &str, path: &str, body: &str) -> Vec<String> {
    let mut out = Vec::new();
    if is_script(ct, path) {
        return js_comments(body);
    }
    if !is_html(ct, body) {
        return out;
    }
    let mut pos = 0;
    while let Some(at) = body[pos..].find("<!--") {
        let start = pos + at;
        let end = body[start + 4..]
            .find("-->")
            .map(|n| start + 4 + n + 3)
            .unwrap_or(body.len());
        out.push(body[start..end].to_string());
        pos = end;
    }
    for (src, inline) in script_blocks(body) {
        if src.is_none() {
            out.extend(js_comments(&inline));
        }
    }
    out
}

/// Find scripts: `<script src>` references and non-empty inline script
/// blocks of HTML responses; a script response is itself one script.
pub fn find_scripts(ct: &str, path: &str, body: &str) -> Vec<String> {
    if is_script(ct, path) {
        return if body.trim().is_empty() {
            Vec::new()
        } else {
            vec![body.trim().to_string()]
        };
    }
    if !is_html(ct, body) {
        return Vec::new();
    }
    script_blocks(body)
        .into_iter()
        .filter_map(|(src, inline)| match src {
            Some(s) => Some(format!("<script src=\"{s}\">")),
            None if !inline.trim().is_empty() => Some(inline.trim().to_string()),
            None => None,
        })
        .collect()
}

/// Run Find comments / Find scripts over the items of a branch, until `stop`.
pub fn find_in_branch(
    entries: &[impl std::borrow::Borrow<HistEntry>],
    origin: &str,
    prefix: &str,
    scripts: bool,
    stop: &AtomicBool,
) -> Vec<(String, String)> {
    let mut rows = Vec::new();
    let mut seen = BTreeSet::new();
    for e in in_branch(entries, origin, prefix) {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let Some(resp) = &e.resp_raw else { continue };
        let (ct, body) = response_text(resp);
        let found = if scripts {
            find_scripts(&ct, &e.path, &body)
        } else {
            find_comments(&ct, &e.path, &body)
        };
        let url = url_of(e);
        for f in found {
            if seen.insert((url.clone(), f.clone())) {
                rows.push((url.clone(), f));
            }
        }
    }
    rows
}

/// Whether `text` has `url` as a whole, or something below it: `/admin` is
/// not named by `/admin2` or `/admin.css`, but it is by `/admin/x` and at
/// the end of a sentence.
fn names_url(text: &str, url: &str) -> bool {
    text.match_indices(url).any(|(at, _)| {
        let mut after = text[at + url.len()..].chars();
        let goes_on = |c: char| c.is_alphanumeric() || matches!(c, '-' | '_' | '~' | '%');
        url.ends_with('/')
            || match after.next() {
                Some('.') => !after.next().is_some_and(goes_on),
                Some(c) => !goes_on(c),
                None => true,
            }
    })
}

/// Find references: items anywhere in the site map whose responses refer to
/// the selected URL: its absolute form, or (for responses from the same
/// origin) its path in a quoted attribute or string. Returns (referring URL,
/// the reference found), as far as it got when `stop` is set.
pub fn find_references(
    entries: &[impl std::borrow::Borrow<HistEntry>],
    origin: &str,
    path: &str,
    stop: &AtomicBool,
) -> Vec<(String, String)> {
    let target_abs = format!("{origin}{path}");
    let bare = path.split('?').next().unwrap_or(path);
    let mut rows = Vec::new();
    let mut seen = BTreeSet::new();
    for e in entries.iter().map(|e| e.borrow()) {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let Some(resp) = &e.resp_raw else { continue };
        let url = url_of(e);
        if !seen.insert(url.clone()) {
            continue;
        }
        let (_, body) = response_text(resp);
        // Same-origin pages: their links resolved the way the crawler
        // resolves them, so relative links (href="admin/") count, and any
        // link under the selected path is a reference to it.
        let resolved = if origin_of(e) == origin {
            crate::crawl::crawl_links(origin, &e.path, resp)
                .into_iter()
                .find(|l| webprobe_core::sitemap_compare::path_in_branch(l, bare))
        } else {
            None
        };
        let hit = if names_url(&body, &target_abs) {
            Some(target_abs.clone())
        } else if let Some(l) = resolved {
            Some(l)
        } else if origin_of(e) == origin && bare.len() > 1 {
            ['"', '\'']
                .iter()
                .map(|q| format!("{q}{bare}"))
                .find(|needle| names_url(&body, needle))
                .map(|n| n[1..].to_string())
        } else {
            None
        };
        if let Some(h) = hit {
            rows.push((url, h));
        }
    }
    rows
}

/// Site map node context menu: copy URLs and the Engagement tools submenu.
/// `origin` is the host node (`scheme://host`), `branch` the node path.
pub use crate::site_map::origin_host;

/// The paths the site map has of one host, apart by whether the origin of a
/// branch has them or another port or protocol of that host. An issue keeps
/// only its host, so this tells on which of them it was found.
#[derive(Default)]
pub struct SeenPaths {
    here: BTreeSet<String>,
    elsewhere: BTreeSet<String>,
}

impl SeenPaths {
    /// The paths of the host of `origin` in the history and the crawl.
    pub fn of(shared: &Shared, origin: &str) -> Self {
        let mut seen = Self::default();
        for list in [&shared.history, &shared.crawl.items] {
            list.ids(Which::All, |e| {
                seen.note(e, origin);
                false
            });
        }
        seen
    }

    fn note(&mut self, e: &impl crate::net::Listed, origin: &str) {
        if e.host() == origin_host(origin) {
            let paths = if crate::net::history_host_is(e, origin) {
                &mut self.here
            } else {
                &mut self.elsewhere
            };
            let path = bare_path(e.path());
            if !paths.contains(path) {
                paths.insert(path.to_string());
            }
        }
    }
}

fn bare_path(path: &str) -> &str {
    path.split(['?', '#']).next().unwrap_or(path)
}

/// Whether a URL or an origin is https, and its port.
fn service_of(url: &str) -> Option<(bool, u16)> {
    let (scheme, rest) = url.split_once("://")?;
    let https = scheme.eq_ignore_ascii_case("https");
    if !https && !scheme.eq_ignore_ascii_case("http") {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    let port = match authority[origin_host(authority).len()..].strip_prefix(':') {
        Some(port) => port.parse().ok()?,
        None if https => 443,
        None => 80,
    };
    Some((https, port))
}

/// The port the Host header of `request` names for `host`.
fn named_port(request: &[u8], host: &str) -> Option<u16> {
    let head = String::from_utf8_lossy(&request[..request.len().min(16 * 1024)]);
    let authority = head
        .lines()
        .skip(1)
        .take_while(|line| !line.is_empty())
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case("host"))?
        .1
        .trim();
    let name = origin_host(authority);
    if !name.eq_ignore_ascii_case(host) {
        return None;
    }
    authority[name.len()..].strip_prefix(':')?.parse().ok()
}

/// Whether `issue` was found on `origin`, not on another port or protocol of
/// its host: by the URL an extension gave, else by the port its request
/// names, else by where the site map has its path. An issue none of them
/// places belongs to every origin of its host.
fn found_on(issue: &crate::scan::ScanIssue, origin: &str, seen: &SeenPaths) -> bool {
    if issue.host != origin_host(origin) {
        return false;
    }
    let here = service_of(origin);
    if let Some(given) = issue.base_url.as_deref().and_then(service_of) {
        return Some(given) == here;
    }
    let named = issue
        .evidence
        .iter()
        .find_map(|e| named_port(&e.request, &issue.host));
    if let (Some(named), Some((_, port))) = (named, here)
        && named != port
    {
        return false;
    }
    let path = bare_path(&issue.path);
    seen.here.contains(path) || !seen.elsewhere.contains(path)
}

/// Ids of the issues located in a branch of the site map.
pub fn issues_in_branch(
    issues: &[crate::scan::ScanIssue],
    origin: &str,
    prefix: &str,
    seen: &SeenPaths,
) -> Vec<u64> {
    issues
        .iter()
        .filter(|i| webprobe_core::sitemap_compare::path_in_branch(&i.path, prefix))
        .filter(|i| found_on(i, origin, seen))
        .map(|i| i.id)
        .collect()
}

/// Whether `e` lies in the branch `prefix` of `origin`.
pub fn is_in_branch(e: &impl crate::net::Listed, origin: &str, prefix: &str) -> bool {
    crate::net::history_host_is(e, origin)
        && webprobe_core::sitemap_compare::path_in_branch(e.path(), prefix)
}

/// Where the site map tree keeps whether the folder at `path` of `origin` is
/// open: egui's memory, under an id that does not depend on the widgets
/// around it, so the menu can open folders that are not on screen yet.
pub fn folder_id(origin: &str, path: &str) -> egui::Id {
    egui::Id::unique(("site", origin, path))
}

/// Which tree's open state is meant: [`folder_id`] for the main site map,
/// [`window_folder_id`] for the second window.
pub(crate) type FolderIds = fn(&str, &str) -> egui::Id;

/// The second window's tree opens and closes on its own.
pub(crate) fn window_folder_id(origin: &str, path: &str) -> egui::Id {
    folder_id(origin, path).with("site_window")
}

fn pending_open_id() -> egui::Id {
    egui::Id::unique("site_map_folders_to_open")
}

fn folders_below(
    ids: FolderIds,
    origin: &str,
    path: &str,
    node: &MapNode,
    requested_only: bool,
    out: &mut Vec<egui::Id>,
) {
    if node.children.is_empty() || requested_only && !node.children.values().any(|c| c.requested) {
        return;
    }
    out.push(ids(origin, path));
    for (name, child) in node.children.iter() {
        folders_below(
            ids,
            origin,
            &format!("{path}{name}"),
            child,
            requested_only,
            out,
        );
    }
}

/// Target > Site map > "Expand branch": open the folder `node` (at `path` of
/// `origin`) and every folder below it. With `requested_only` ("Expand
/// requested items") only the folders that lead to a requested item.
///
/// The folders open at the start of the next frame
/// ([`open_expanded_folders`]): the menu is drawn inside the header of the
/// folder it belongs to, and that header writes its own (closed) state back
/// when it has finished drawing, after anything the menu stored.
pub fn expand_folders(
    ctx: &egui::Context,
    ids: FolderIds,
    origin: &str,
    path: &str,
    node: &MapNode,
    requested_only: bool,
) {
    let mut open = Vec::new();
    folders_below(ids, origin, path, node, requested_only, &mut open);
    if !open.is_empty() {
        ctx.data_mut(|d| d.insert_temp(pending_open_id(), open));
        ctx.request_repaint();
    }
}

/// Open the folders an expand command asked for. Called before the tree is
/// drawn.
pub fn open_expanded_folders(ctx: &egui::Context) {
    let ids: Option<Vec<egui::Id>> = ctx.data_mut(|d| d.remove_temp(pending_open_id()));
    for id in ids.unwrap_or_default() {
        let mut state =
            egui::collapsing_header::CollapsingState::load_with_default_open(ctx, id, false);
        state.set_open(true);
        state.store(ctx);
    }
}

/// The Burp label of the second-window entry, in both site map menus.
pub(crate) const NEW_SITE_WINDOW: &str = "Show new site map window";

/// Site map View: the label and whether it is the tab view.
pub(crate) const SITE_VIEWS: [(&str, bool); 2] = [("Split view", false), ("Tab view", true)];

/// Both site map menus' "View" submenu: the Contents table and the messages
/// together, or in tabs.
pub(crate) fn view_menu(ui: &mut egui::Ui, tabs: &mut bool) {
    ui.menu_button("View", |ui| {
        for (label, value) in SITE_VIEWS {
            if ui.radio_value(tabs, value, label).clicked() {
                ui.close();
            }
        }
    });
}

/// One entry of an "Engagement tools" submenu.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tool {
    Search,
    Comments,
    Scripts,
    References,
    Analyze,
    Discover,
    Schedule,
    /// A Contents row only; the caller has the row's messages and makes it.
    CsrfPoc,
    GraphqlOperations,
    GuessParameters,
    /// A Contents row only, as it needs the row's request.
    SmugglingProbe,
    ScanPorts,
    Recon,
    Subdomains,
    Bypass,
    VirtualHosts,
    /// Opens its own window, with limits, pause and stop.
    ShortNames,
    /// Opens the Sensitive data window on the branch.
    SensitiveData,
    Secrets,
    Technologies,
}

impl Tool {
    /// Whether it runs as the one site map tool job, so it waits while
    /// another does.
    fn is_job(self) -> bool {
        matches!(
            self,
            Tool::Comments
                | Tool::Scripts
                | Tool::References
                | Tool::Secrets
                | Tool::Technologies
                | Tool::GuessParameters
                | Tool::ScanPorts
                | Tool::Recon
                | Tool::Subdomains
                | Tool::Bypass
                | Tool::VirtualHosts
        )
    }
}

/// The submenu's entries: label, tool and hover text (none when empty).
/// Burp's come first, in Burp's order; WebProbe's own follow.
pub(crate) const ENGAGEMENT_TOOLS: &[(&str, Tool, &str)] = &[
    ("Search", Tool::Search, ""),
    ("Find comments", Tool::Comments, ""),
    ("Find scripts", Tool::Scripts, ""),
    ("Find references", Tool::References, ""),
    ("Analyze target", Tool::Analyze, ""),
    ("Discover content", Tool::Discover, ""),
    (
        "Schedule task",
        Tool::Schedule,
        "Scan this URL, pause or resume tasks, or save the project at a set time",
    ),
    ("Generate CSRF PoC", Tool::CsrfPoc, ""),
    (
        "GraphQL operations",
        Tool::GraphqlOperations,
        "Queries and mutations from an introspection answer or a schema file, with a request for each (InQL style)",
    ),
    (
        "Guess parameters",
        Tool::GuessParameters,
        "Find hidden query parameters (x8 / Param Miner style)",
    ),
    (
        crate::smuggling_probe_ui::LABEL,
        Tool::SmugglingProbe,
        "Run only the request smuggling and desync checks on this request",
    ),
    (
        "Scan ports",
        Tool::ScanPorts,
        "TCP port scan of this host with service identification (RustScan style)",
    ),
    (
        "Recon this site",
        Tool::Recon,
        "Technologies, endpoints and secrets in this site's page and scripts, and a quick content discovery pass, in one run",
    ),
    (
        "Find subdomains",
        Tool::Subdomains,
        "Names under this host's domain from certificate-transparency logs, resolved and probed (subfinder / httpx style). Sends the domain to Cert Spotter and crt.sh.",
    ),
    (
        "Try 403 bypasses",
        Tool::Bypass,
        "Ask for this item again with path tricks, override headers and other methods (403 Bypasser style)",
    ),
    (
        "Discover virtual hosts",
        Tool::VirtualHosts,
        "Try common names in the Host header against this server (gobuster vhost style)",
    ),
    (
        "List IIS short names",
        Tool::ShortNames,
        "Find out whether this folder's 8.3 short file names can be read from the server's answers, and list them (IIS tilde enumeration)",
    ),
    (
        "Find sensitive data",
        Tool::SensitiveData,
        "Run the project's list of regular expressions over what was captured here, edit the list, and see what it found (Sensitive Discoverer style)",
    ),
    (
        "Find endpoints and secrets",
        Tool::Secrets,
        "Endpoints and leaked keys in this host's captured scripts and pages (LinkFinder / gitleaks style)",
    ),
    (
        "Identify technologies",
        Tool::Technologies,
        "Servers, frameworks, CMSs and libraries seen in this host's captured responses",
    ),
];

/// Draw the "Engagement tools" entries and return the one clicked. With
/// `row` (a Contents row) "Generate CSRF PoC" and "Smuggling probe" are
/// among them.
pub(crate) fn engagement_menu(ui: &mut egui::Ui, job_free: bool, row: bool) -> Option<Tool> {
    let mut picked = None;
    for &(label, tool, hover) in ENGAGEMENT_TOOLS {
        if matches!(tool, Tool::CsrfPoc | Tool::SmugglingProbe) && !row {
            continue;
        }
        let mut entry = ui.add_enabled(job_free || !tool.is_job(), egui::Button::new(label));
        if !hover.is_empty() {
            entry = entry.on_hover_text(hover);
        }
        if entry.clicked() {
            picked = Some(tool);
            ui.close();
        }
    }
    picked
}

/// Run an "Engagement tools" entry on the branch `branch` of `origin`.
pub(crate) fn run_engagement_tool(app: &mut crate::App, tool: Tool, origin: &str, branch: &str) {
    let branch = if branch.is_empty() { "/" } else { branch };
    let url = format!("{origin}{branch}");
    match tool {
        // Burp's first entry: the Search window.
        Tool::Search => app.search.open = true,
        Tool::Comments => {
            app.eng.job = Some(ToolJob::find(&app.shared, Find::Comments, origin, branch))
        }
        Tool::Scripts => {
            app.eng.job = Some(ToolJob::find(&app.shared, Find::Scripts, origin, branch))
        }
        Tool::References => {
            app.eng.job = Some(ToolJob::find(&app.shared, Find::References, origin, branch))
        }
        Tool::Analyze => {
            app.eng.analyze.open_for(&app.shared, origin, branch);
        }
        Tool::Discover => app.eng.discovery.open_for(origin, branch),
        Tool::Schedule => app.eng.schedule.open_for(&url),
        // The caller has the row's request and opens these itself.
        Tool::CsrfPoc | Tool::SmugglingProbe => {}
        Tool::GraphqlOperations => {
            (app.eng.graphql).open_for_branch(&app.shared, origin, branch);
        }
        Tool::GuessParameters => app.eng.job = ToolJob::guess_params(app.shared.clone(), url),
        Tool::ScanPorts => app.eng.job = Some(ToolJob::scan_ports(app.shared.clone(), origin)),
        Tool::Recon => app.eng.job = Some(ToolJob::recon_site(app.shared.clone(), origin)),
        Tool::Subdomains => {
            app.eng.job = Some(ToolJob::find_subdomains(app.shared.clone(), origin))
        }
        Tool::Bypass => app.eng.job = Some(ToolJob::bypass_forbidden(app.shared.clone(), url)),
        Tool::VirtualHosts => {
            app.eng.job = Some(ToolJob::discover_vhosts(app.shared.clone(), origin))
        }
        Tool::ShortNames => app.eng.short_names.open_for(origin, branch),
        Tool::SensitiveData => app.eng.sensitive.open_for(origin, branch),
        Tool::Secrets => {
            app.eng.job = Some(ToolJob::find(&app.shared, Find::Secrets, origin, branch))
        }
        Tool::Technologies => {
            app.eng.job = Some(ToolJob::find(
                &app.shared,
                Find::Technologies,
                origin,
                branch,
            ))
        }
    }
}

/// Site map node menu: Burp 2026.11.3's entries in Burp's order, with
/// WebProbe's own (branch scans, Issues, Copy URL) beside their kin. `ids` is
/// the tree the menu was opened in: "Expand branch" opens folders there only.
pub fn site_map_menu(
    ui: &mut egui::Ui,
    app: &mut crate::App,
    origin: &str,
    branch: &str,
    folder: Option<&MapNode>,
    ids: FolderIds,
) {
    // The tree's own path of the node ("" for the host): what its open
    // state is kept under (`folder_id`).
    let tree_path = branch;
    let branch = if branch.is_empty() { "/" } else { branch };
    let whole_host = branch == "/";
    let location = format!("{origin}{branch}");
    ui.label(egui::RichText::new(&location).strong().size(12.5));
    ui.separator();
    if ui.button("Add to scope").clicked() {
        app.shared.scope.lock().add_url(&location, true);
        webprobe_core::ext_host::scope_changed(&app.shared);
        crate::feedback::toast(
            crate::feedback::Level::Success,
            format!("Added {location} to target scope"),
        );
        ui.close();
    }
    if ui.button("Remove from scope").clicked() {
        app.shared.scope.lock().add_url(&location, false);
        webprobe_core::ext_host::scope_changed(&app.shared);
        crate::feedback::toast(
            crate::feedback::Level::Success,
            format!("Excluded {location} from target scope"),
        );
        ui.close();
    }
    // Burp's two tree commands; a file has nothing to expand.
    if let Some(node) = folder {
        ui.separator();
        for (label, requested_only) in [("Expand branch", false), ("Expand requested items", true)]
        {
            if ui.button(label).clicked() {
                expand_folders(ui.ctx(), ids, origin, tree_path, node, requested_only);
                ui.close();
            }
        }
    }
    // #1232: "Record an issue" on a site map item, for its latest message
    // with a response (Burp's Target > Site map context menu).
    // Asked for on every frame the menu is open, so kept until the rows change.
    let latest = |store: &ProxyHistory| {
        let answered = |e: &Row| e.has_response && is_in_branch(e, origin, branch);
        store.newest(Which::Proxied, 1, answered).pop()
    };
    let (history, crawl) = (&app.shared.history, &app.shared.crawl.items);
    let latest = if whole_host {
        None
    } else {
        let key = crate::target_view::NodeMenuKey {
            origin: origin.to_string(),
            branch: branch.to_string(),
            stamps: [history.stamp(), crawl.stamp()],
            edits: [history.shown_edits(), crawl.shown_edits()],
        };
        let found = || latest(crawl).or_else(|| latest(history));
        (*app.target.menu_latest.rows_for(key, found)).clone()
    };
    if let Some(e) = latest
        && let Some(pick) = crate::manual_issue_ui::record_menu(ui, true, true)
    {
        let entry = vec![crate::net::HistEntry::clone(&e)];
        crate::item_commands::with_messages(app, entry, move |app, entry| {
            let [e] = entry else { return };
            crate::manual_issue_ui::open_for_entry(app, pick, e, &e.req_raw, e.resp_raw.as_deref());
        });
    }
    ui.separator();
    let scan = |ui: &mut egui::Ui, app: &mut crate::App, prefix: &str, active: bool| {
        scan_branch(&app.shared, origin, prefix, active);
        ui.close();
    };
    // Burp's "Scan": an audit of what the node holds.
    if ui.button("Scan").clicked() {
        scan(ui, app, branch, true);
    }
    if ui.button("Passively scan this host").clicked() {
        scan(ui, app, "/", false);
    }
    if ui.button("Actively scan this host").clicked() {
        scan(ui, app, "/", true);
    }
    if !whole_host {
        if ui.button("Passively scan this branch").clicked() {
            scan(ui, app, branch, false);
        }
        if ui.button("Actively scan this branch").clicked() {
            scan(ui, app, branch, true);
        }
    }
    ui.separator();
    let job_free = app.eng.job.is_none();
    let mut tool = None;
    ui.menu_button("Engagement tools", |ui| {
        tool = engagement_menu(ui, job_free, false);
    });
    if let Some(tool) = tool {
        run_engagement_tool(app, tool, origin, branch);
    }
    ui.menu_button("Issues", |ui| {
        if ui.button("Report issues").clicked() {
            let seen = SeenPaths::of(&app.shared, origin);
            let ids = issues_in_branch(&app.shared.issues.lock(), origin, branch, &seen);
            if ids.is_empty() {
                crate::feedback::toast(
                    crate::feedback::Level::Info,
                    "No issues in this part of the site map",
                );
            } else {
                app.eng.report.open_for(ids);
            }
            ui.close();
        }
        if ui.button("Delete issues").clicked() {
            let seen = SeenPaths::of(&app.shared, origin);
            let ids = issues_in_branch(&app.shared.issues.lock(), origin, branch, &seen);
            if crate::undo::delete_issues(app, |i| ids.contains(&i.id)) == 0 {
                crate::feedback::toast(
                    crate::feedback::Level::Info,
                    "No issues in this part of the site map",
                );
            }
            ui.close();
        }
    });
    ui.separator();
    if ui.button("Delete item").clicked() {
        crate::undo::delete_branch(
            app,
            |e| is_in_branch(e, origin, branch),
            |o, p| o == origin && webprobe_core::sitemap_compare::path_in_branch(p, branch),
        );
        ui.close();
    }
    ui.separator();
    if ui.button("Copy URL").clicked() {
        ui.ctx().copy_text(location.clone());
        ui.close();
    }
    let copy = |ui: &mut egui::Ui, app: &mut crate::App, prefix: &str| {
        let (ctx, origin, prefix) = (ui.ctx().clone(), origin.to_string(), prefix.to_string());
        let find = move |shared: &Shared, _: &Wanted| {
            let entries = site_entries(shared, |e| is_in_branch(e, &origin, &prefix));
            let links: Vec<(String, String)> = shared.crawl.links.lock().iter().cloned().collect();
            urls_in_branch(&entries, &links, &origin, &prefix)
        };
        after(app, "Copying the URLs".into(), find, move |_, urls| {
            let n = urls.len();
            ctx.copy_text(urls.join("\n"));
            crate::feedback::toast(
                crate::feedback::Level::Success,
                webprobe_core::util::plurals(format!("Copied {n} URL(s)")),
            );
        });
    };
    if ui.button("Copy URLs in this host").clicked() {
        copy(ui, app, "/");
        ui.close();
    }
    if ui.button("Copy URLs in this branch").clicked() {
        copy(ui, app, branch);
        ui.close();
    }
    // Burp's "Copy links in this host": every link found in the responses
    // of the host's items (the branch's, for a node below the host).
    let copy_links = |ui: &mut egui::Ui, app: &mut crate::App, prefix: &str| {
        let (ctx, origin, prefix) = (ui.ctx().clone(), origin.to_string(), prefix.to_string());
        let find = move |shared: &Shared, wanted: &Wanted| {
            let mut links = BTreeSet::new();
            // Each item goes, with its messages, before the next is read.
            for e in site_entries(shared, |e| is_in_branch(e, &origin, &prefix)) {
                if !wanted.is() {
                    break;
                }
                let found = crate::reqfmt::links_in_response(&e);
                links.extend(found.lines().filter(|l| !l.is_empty()).map(str::to_string));
            }
            links
        };
        after(app, "Copying the links".into(), find, move |_, links| {
            let n = links.len();
            ctx.copy_text(links.into_iter().collect::<Vec<_>>().join("\n"));
            crate::feedback::toast(
                crate::feedback::Level::Success,
                webprobe_core::util::plurals(format!("Copied {n} link(s)")),
            );
        });
    };
    if ui
        .button(if whole_host {
            "Copy links in this host"
        } else {
            "Copy links in this branch"
        })
        .clicked()
    {
        copy_links(ui, app, branch);
        ui.close();
    }
    if ui.button("Save items").clicked() {
        // Numbered in order: the history and the crawl number their items
        // independently, so their ids would name two files alike.
        let (origin, branch) = (origin.to_string(), branch.to_string());
        let find = move |shared: &Shared, wanted: &Wanted| {
            (site_entries(shared, |e| is_in_branch(e, &origin, &branch)).into_iter())
                .take_while(|_| wanted.is())
                .enumerate()
                .map(|(n, e)| {
                    let name = format!("item-{}.http", n + 1);
                    (name, crate::save_as::item_bytes(&e))
                })
                .collect::<Vec<_>>()
        };
        after(app, "Reading the items to save".into(), find, |_, files| {
            if files.is_empty() {
                crate::feedback::toast(
                    crate::feedback::Level::Info,
                    "No items in this part of the site map",
                );
            } else {
                crate::save_as::ask(files);
            }
        });
        ui.close();
    }
    ui.separator();
    if ui.button("Compare site maps").clicked() {
        app.eng.compare.open_for(origin, branch);
        ui.close();
    }
    ui.separator();
    view_menu(ui, &mut app.target.site_tabs);
    if ui.button(NEW_SITE_WINDOW).clicked() {
        app.target.open_window();
        ui.close();
    }
    let (of, under) = (origin.to_string(), branch.to_string());
    let node = (origin, branch);
    crate::ext_menu::site_submenu(ui, &app.shared, "SITE_MAP_TREE", node, move |shared| {
        let most = crate::ext_menu::SITE_ITEMS + 1;
        let newest = |store: &ProxyHistory, which| {
            store.newest(which, most, |e: &Row| is_in_branch(e, &of, &under))
        };
        let browsed = newest(&shared.history, Which::Proxied);
        let crawled = newest(&shared.crawl.items, Which::All);
        (browsed.into_iter().map(|e| (false, e)))
            .chain(crawled.into_iter().map(|e| (true, e)))
            .collect()
    });
    ui.separator();
    // WebProbe's own guides, as Proxy history's documentation entry opens.
    if ui.button("Site map documentation").clicked() {
        app.tab = crate::nav::Tab::Discover;
        ui.close();
    }
}

/// The Find comments / scripts / references results window.
fn find_window(app: &mut crate::App, ctx: &egui::Context) {
    let Some(f) = app.eng.find.as_mut() else {
        return;
    };
    let mut open = true;
    // A results list kept open beside the site map: a floating panel.
    crate::dialog::panel(f.title.clone())
        .default_pos(crate::theme::window_pos(ctx))
        .id(egui::Id::unique("engagement_find"))
        .resizable(true)
        .default_width(760.0)
        .default_height(460.0)
        .show_panel(ctx, &mut open, |ui| {
            ui.horizontal(|ui| {
                ui.label(format!("{} results", f.rows.len()));
                if ui.button("Copy all").clicked() {
                    let text: Vec<String> = f
                        .rows
                        .iter()
                        .map(|(u, t)| format!("{u}\t{}", t.replace('\n', " ")))
                        .collect();
                    ui.ctx().copy_text(text.join("\n"));
                }
            });
            ui.separator();
            egui::ScrollArea::vertical()
                .id_salt("find_rows")
                .max_height(220.0)
                .show(ui, |ui| {
                    egui::Grid::new("find_grid")
                        .striped(crate::ui_prefs::striped())
                        .num_columns(2)
                        .show(ui, |ui| {
                            ui.strong("URL");
                            ui.strong(f.column);
                            ui.end_row();
                            for (n, (url, text)) in f.rows.iter().enumerate() {
                                let first: String = text
                                    .lines()
                                    .next()
                                    .unwrap_or("")
                                    .chars()
                                    .take(120)
                                    .collect();
                                if ui.selectable_label(f.sel == Some(n), url).clicked() {
                                    f.sel = Some(n);
                                }
                                ui.label(first);
                                ui.end_row();
                            }
                        });
                });
            ui.separator();
            if let Some((_, text)) = f.sel.and_then(|n| f.rows.get(n)) {
                let mut t = text.clone();
                egui::ScrollArea::vertical()
                    .id_salt("find_text")
                    .show(ui, |ui| {
                        ui.add(
                            egui::TextEdit::multiline(&mut t)
                                .code_editor()
                                .desired_width(f32::INFINITY),
                        );
                    });
            }
        });
    if !open {
        app.eng.find = None;
    }
}

/// Draw every window this area owns. Called once per frame from
/// `ui::settings_window`, which runs on every tab.
pub fn windows(app: &mut crate::App, ctx: &egui::Context) {
    crate::project_start::recovery_prompt(app, ctx);
    crate::report::report_window(app, ctx);
    find_window(app, ctx);
    tool_job_window(app, ctx);
    crate::target_analysis_ui::window(&mut app.eng.analyze, ctx);
    crate::discovery::discovery_window(app, ctx);
    crate::schedule::poll(app);
    crate::schedule::window(app, ctx);
    crate::sitemap_compare_ui::window(app, ctx);
    browser_recovery_window(app, ctx);
    crate::manual_issue_ui::windows(app, ctx);
    crate::param_guess_ui::window(app, ctx);
    crate::smuggling_probe_ui::window(app, ctx);
    crate::short_names_ui::window(app, ctx);
    crate::sensitive_ui::window(app, ctx);
}

/// Burp's in-browser session recovery prompt: a "check session" rule found
/// the session invalid and a request is waiting while the user logs in
/// again through the proxied browser.
fn browser_recovery_window(app: &mut crate::App, ctx: &egui::Context) {
    let Some(p) = app.shared.session.browser_recovery.pending() else {
        return;
    };
    let mut open = true;
    crate::dialog::window("Session recovery")
        .id(egui::Id::unique(("browser_recovery", p.id)))
        .default_pos(crate::theme::window_pos(ctx))
        .resizable(false)
        .show_dialog(ctx, &mut open, |ui| {
            ui.label(format!("Session handling rule \"{}\" found that the session with {} is no longer valid.", p.rule, p.host));
            ui.label("Log in again in the browser (its traffic goes through the proxy and refreshes the cookie jar), then click Done. The waiting request is then sent with the new session.");
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.button("Open browser").clicked() {
                    crate::browser_launch_task::launch_preconfigured_browser(&app.shared);
                }
                if ui.button("Done").clicked() {
                    app.shared.session.browser_recovery.answer(true);
                }
                if ui.button("Cancel").clicked() {
                    app.shared.session.browser_recovery.answer(false);
                }
            });
        });
    // Escape or the close button is Cancel.
    if !open {
        app.shared.session.browser_recovery.answer(false);
    }
    ctx.request_repaint_after(std::time::Duration::from_millis(500));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn branch_helpers_select_issues_and_remove_items() {
        assert_eq!(
            [
                origin_host("http://app.local"),
                origin_host("https://app.local:8443"),
                origin_host("app.local")
            ],
            ["app.local", "app.local", "app.local"]
        );
        let issue = |id: u64, host: &str, path: &str| crate::scan::ScanIssue {
            id,
            host: host.into(),
            path: path.into(),
            ..Default::default()
        };
        let issues = vec![
            issue(1, "app.local", "/admin/users"),
            issue(2, "app.local", "/"),
            issue(3, "other.local", "/admin"),
            issue(4, "app.local", "/admin"),
        ];
        assert_eq!(
            issues_in_branch(&issues, "http://app.local", "/admin", &SeenPaths::default()),
            vec![1, 4]
        );
        assert_eq!(
            issues_in_branch(&issues, "http://app.local:80", "/", &SeenPaths::default()),
            vec![1, 2, 4]
        );
        assert!(
            issues_in_branch(&issues, "http://none.local", "/", &SeenPaths::default()).is_empty()
        );

        let items = webprobe_core::history::ProxyHistory::default();
        items.extend([
            entry(1, "/admin/a", ""),
            entry(2, "/public", ""),
            entry(3, "/admin", ""),
        ]);
        assert_eq!(
            items.retain(|e| !is_in_branch(e, "http://app.local", "/admin")),
            2
        );
        assert_eq!(items.ids(Which::All, |_| true), vec![2]);
        // Another origin's items are left alone.
        assert_eq!(
            items.retain(|e| !is_in_branch(e, "http://other.local", "/")),
            0
        );
        assert_eq!(items.len(), 1);
    }

    #[test]
    fn a_branch_leaves_the_issues_of_siblings_and_of_other_ports_alone() {
        let issue = |id: u64, path: &str| crate::scan::ScanIssue {
            id,
            host: "app.local".into(),
            path: path.into(),
            ..Default::default()
        };
        let asked = |id: u64, host: &str| crate::scan::ScanIssue {
            evidence: vec![crate::scan::ScanEvidence::new(
                format!("GET /admin HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes(),
                None,
            )],
            ..issue(id, "/admin")
        };
        let given = |id: u64, url: &str| crate::scan::ScanIssue {
            base_url: Some(url.into()),
            ..issue(id, "/admin")
        };
        let issues = [
            issue(1, "/admin?x=1"),
            issue(2, "/admin2"),
            issue(3, "/admin/only-8080"),
            issue(4, "/admin/both"),
            issue(5, "/admin/nowhere"),
            asked(6, "app.local:8080"),
            asked(7, "app.local"),
            given(8, "http://app.local:8080/admin"),
            given(9, "http://app.local/admin"),
            given(10, "https://app.local/admin"),
        ];
        let find = |origin: &str| {
            let mut seen = SeenPaths::default();
            for (port, path) in [
                (80, "/admin"),
                (80, "/admin/both"),
                (8080, "/admin"),
                (8080, "/admin/both?y"),
                (8080, "/admin/only-8080"),
            ] {
                seen.note(
                    &HistEntry {
                        port,
                        ..entry(1, path, "")
                    },
                    origin,
                );
            }
            issues_in_branch(&issues, origin, "/admin", &seen)
        };
        assert_eq!(find("http://app.local"), [1, 4, 5, 7, 9]);
        assert_eq!(find("http://app.local:8080"), [1, 3, 4, 5, 6, 7, 8]);
    }

    #[test]
    fn references_to_a_longer_name_are_not_references() {
        let page = |id: u64, body: &str| {
            let head = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n";
            entry(id, &format!("/{id}"), &format!("{head}{body}"))
        };
        let e = vec![
            page(1, "<a href=\"/admin2\">x</a>"),
            page(
                2,
                "see http://app.local/admin-old and http://app.local/admin.css",
            ),
            page(3, "<script>go('/admin_x')</script>"),
            page(4, "see http://app.local/admin."),
            page(5, "<a href=\"/admin/users\">x</a>"),
            page(6, "<script>go('/admin?tab=1')</script>"),
        ];
        let found: Vec<String> = find_references(&e, "http://app.local", "/admin", &GO)
            .into_iter()
            .map(|(url, _)| url)
            .collect();
        assert_eq!(
            found,
            [
                "http://app.local/4",
                "http://app.local/5",
                "http://app.local/6"
            ]
        );
    }

    fn entry(id: u64, path: &str, resp: &str) -> HistEntry {
        HistEntry {
            id,
            host: "app.local".into(),
            port: 80,
            path: path.into(),
            method: "GET".into(),
            resp_raw: Some(resp.as_bytes().to_vec().into()),
            ..Default::default()
        }
    }

    #[test]
    fn js_comments_skip_strings_and_urls() {
        let src = "var u = \"http://x/y\"; // real comment\nlet t = `a // not ${b}`; /* block\n two */ x = '/*no*/';";
        assert_eq!(
            js_comments(src),
            vec![
                "// real comment".to_string(),
                "/* block\n two */".to_string()
            ]
        );
    }

    #[test]
    fn comments_in_html_and_inline_scripts() {
        let html = "<html><!-- TODO: remove admin link --><script>// debug only\nvar a=1;</script><script src=\"/x.js\">// ignored</script></html>";
        let c = find_comments("text/html", "/", html);
        assert_eq!(
            c,
            vec![
                "<!-- TODO: remove admin link -->".to_string(),
                "// debug only".to_string()
            ]
        );
        // Script responses are scanned as JavaScript; other types are skipped.
        assert_eq!(
            find_comments("application/javascript", "/a.js", "x=1;/*k*/"),
            vec!["/*k*/".to_string()]
        );
        assert!(find_comments("image/png", "/a.png", "<!-- no -->").is_empty());
    }

    #[test]
    fn scripts_lists_src_and_inline_blocks() {
        let html = "<SCRIPT type=text/javascript SRC='/main.js'></SCRIPT><script>\n alert(1)\n</script><script> </script>";
        assert_eq!(
            find_scripts("text/html", "/", html),
            vec![
                "<script src=\"/main.js\">".to_string(),
                "alert(1)".to_string()
            ]
        );
        assert_eq!(find_scripts("", "/app.js", "f()"), vec!["f()".to_string()]);
    }

    #[test]
    fn branch_urls_are_deduped_sorted_and_include_unrequested_links() {
        let e = vec![
            entry(1, "/b/2", ""),
            entry(2, "/a", ""),
            entry(3, "/b/1?x=1", ""),
            entry(4, "/b/2", ""),
        ];
        let links = vec![
            ("http://app.local".to_string(), "/b/3".to_string()),
            ("http://other".to_string(), "/b/9".to_string()),
        ];
        assert_eq!(
            urls_in_branch(&e, &links, "http://app.local", "/"),
            vec![
                "http://app.local/a",
                "http://app.local/b/1?x=1",
                "http://app.local/b/2",
                "http://app.local/b/3"
            ]
        );
        assert_eq!(
            urls_in_branch(&e, &links, "http://app.local", "/b/1"),
            vec!["http://app.local/b/1?x=1"]
        );
    }

    /// Not stopped.
    static GO: AtomicBool = AtomicBool::new(false);

    /// The menu's searches run on a worker and end where Stop finds them.
    #[test]
    fn a_menu_search_runs_in_the_background_and_stops() {
        let shared = Shared::in_memory();
        let html = "HTTP/1.1 200 OK\r\nServer: nginx/1.2\r\nContent-Type: text/html\r\n\r\n<!-- c1 --><script src=\"/a.js\"></script>";
        shared.history.push(entry(1, "/p", html));
        let origin = "http://app.local";
        let rows = |find| {
            let job = ToolJob::find(&shared, find, origin, "/");
            loop {
                if let Some(rows) = job.out.lock().take() {
                    return rows;
                }
                std::thread::yield_now();
            }
        };
        assert_eq!(rows(Find::Comments)[0].1, "<!-- c1 -->");
        assert_eq!(rows(Find::Scripts).len(), 1);
        assert_eq!(rows(Find::References)[0].0, "http://app.local/p");
        assert!(rows(Find::Technologies)[0].1.starts_with("Nginx 1.2"));
        assert_eq!(rows(Find::Secrets).len(), 1);
        let stop = AtomicBool::new(true);
        let all = shared.history.every_row();
        for find in [Find::Comments, Find::Scripts, Find::References] {
            assert!(find.rows(&all, origin, "/", &stop).is_empty());
        }
    }

    /// Issues of a project's messages do not land in the project opened
    /// while they were being checked.
    #[test]
    fn a_passive_scan_adds_its_issues_and_ends_with_its_project() {
        webprobe_active_checks::register();
        webprobe_passive_checks::register();
        let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: session=abc\r\n\r\n<form><input type=password name=p></form>";
        let scan = |replaced: bool| {
            let shared = Shared::in_memory();
            shared.history.push(entry(1, "/login", resp));
            let loads = shared.history.loads();
            if replaced {
                shared.history.replace_all(Vec::new());
            }
            passive_check_rows(&shared, &[Arc::new(entry(1, "/login", resp))], loads);
            shared.issues.lock().len()
        };
        assert!(scan(false) > 0);
        assert_eq!(scan(true), 0);
    }

    #[test]
    fn find_in_branch_reports_each_hit_once() {
        let html = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<!-- c1 --><p>x</p>";
        let e = vec![
            entry(1, "/p", html),
            entry(2, "/p", html),
            entry(3, "/q", "HTTP/1.1 200 OK\r\n\r\nnone"),
        ];
        assert_eq!(
            find_in_branch(&e, "http://app.local", "/", false, &GO),
            vec![("http://app.local/p".to_string(), "<!-- c1 -->".to_string())]
        );
    }

    #[test]
    fn references_resolve_relative_links() {
        let listing = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<a href=\"admin/\">admin/</a><a href=\"login.php\">l</a>";
        let e = vec![
            entry(1, "/", listing),
            entry(
                2,
                "/x",
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<a href=\"../other\">o</a>",
            ),
        ];
        let r = find_references(&e, "http://app.local", "/admin/", &GO);
        assert_eq!(
            r,
            vec![("http://app.local/".to_string(), "/admin/".to_string())]
        );
        assert_eq!(
            find_references(&e, "http://app.local", "/", &GO).len(),
            2,
            "the whole host: both pages link inside it"
        );
    }

    #[test]
    fn references_match_absolute_and_same_origin_paths() {
        let e = vec![
            entry(
                1,
                "/index",
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<a href=\"/admin/panel\">x</a>",
            ),
            entry(
                2,
                "/other",
                "HTTP/1.1 200 OK\r\n\r\nsee http://app.local/admin/panel now",
            ),
            entry(3, "/none", "HTTP/1.1 200 OK\r\n\r\n/adminx"),
        ];
        let r = find_references(&e, "http://app.local", "/admin/panel", &GO);
        assert_eq!(
            r,
            vec![
                (
                    "http://app.local/index".to_string(),
                    "/admin/panel".to_string()
                ),
                (
                    "http://app.local/other".to_string(),
                    "http://app.local/admin/panel".to_string()
                ),
            ]
        );
    }

    #[test]
    fn response_text_decodes_chunked_and_gzip() {
        use std::io::Write;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(b"<!-- zipped -->").unwrap();
        let body = gz.finish().unwrap();
        let mut raw = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
        raw.extend(body);
        let (ct, text) = response_text(&raw);
        assert_eq!(ct, "text/html");
        assert_eq!(text, "<!-- zipped -->");
    }
}
