//! L-03 Content discovery (Burp: Target > site map > Engagement tools >
//! Discover content).
//!
//! Burp's dialog (burp.Zrf3 "Discover content", Zrf7 "Filenames", Zrfa "File
//! extensions", Zrft "Discovery engine") is a wordlist-driven brute force of a
//! site-map branch. Defaults read from those classes: "Discover: Files and
//! directories", "Recurse subdirectories" on with "Max depth: 16", case
//! sensitivity "Auto-detect", "Add discovered content to suite site map".
//! The extension lists and thread counts are encrypted in the jar; the values
//! used here are inferred (marked below).
//!
//! Wordlists: Burp's built-in short/long file and directory lists live in its
//! resources (PayloadStrings/"Filenames - short.pay" etc.). They are loaded at
//! runtime from `$WEBPROBE_WORDLIST_DIR` or an extracted Burp jar when present;
//! otherwise a small built-in list is used. Custom list files can be added.
//!
//! Safety: discovery only runs when the user presses Start; it is bounded by a
//! request cap, a fixed thread count and a stop flag. Soft-404 handling: each
//! directory is first probed with random file and directory names; responses
//! that look like those baselines are not reported.

use crate::dialog::WindowExt as _;
use eframe::egui;

use std::sync::Arc;
use std::sync::atomic::Ordering;

use crate::table::{self, Column, TableState};

pub use webprobe_core::discovery::*;
// ---------------------------------------------------------------------------
// UI

/// Dialog and run state.
pub struct DiscoveryUi {
    pub open: bool,
    pub origin: String,
    pub cfg: DiscoveryConfig,
    pub extensions: String,
    pub variants: String,
    pub threads: String,
    pub max_depth: String,
    pub max_requests: String,
    pub rate_limit: String,
    pub time_limit: String,
    pub short_files: bool,
    pub long_files: bool,
    pub short_dirs: bool,
    pub long_dirs: bool,
    pub extensions_except: String,
    pub custom_files: String,
    pub custom_dirs: String,
    pub add_to_site_map: bool,
    pub run: Option<Arc<Progress>>,
    /// Results already copied into the site map.
    pub added: usize,
    pub sel: Option<usize>,
    pub status: String,
    table: TableState,
}

impl Default for DiscoveryUi {
    fn default() -> Self {
        let cfg = DiscoveryConfig::default();
        let except = cfg.extensions_except.join(",");
        Self {
            open: false,
            origin: String::new(),
            extensions: cfg.extensions.join(","),
            variants: cfg.variant_extensions.join(","),
            threads: cfg.threads.to_string(),
            max_depth: cfg.max_depth.to_string(),
            max_requests: cfg.max_requests.to_string(),
            rate_limit: cfg.rate_limit.to_string(),
            time_limit: cfg.time_limit_secs.to_string(),
            cfg,
            short_files: true,
            long_files: false,
            short_dirs: true,
            long_dirs: false,
            extensions_except: except,
            custom_files: String::new(),
            custom_dirs: String::new(),
            add_to_site_map: true,
            run: None,
            added: 0,
            sel: None,
            status: String::new(),
            table: TableState::default(),
        }
    }
}

impl DiscoveryUi {
    /// Open the dialog on a site-map node.
    pub fn open_for(&mut self, origin: &str, branch: &str) {
        self.open = true;
        self.origin = origin.to_string();
        let dir = match branch.rfind('/') {
            Some(i) => branch[..=i].to_string(),
            None => "/".into(),
        };
        self.cfg.start_dir = dir;
    }
}

fn split_list(s: &str) -> Vec<String> {
    s.split([',', ' ', '\n'])
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .map(str::to_string)
        .collect()
}

fn start_from_ui(app: &mut crate::App) {
    let d = &mut app.eng.discovery;
    let Some((https, host, port, authority)) = parse_origin(&d.origin) else {
        d.status = format!("Not a site-map host: {}", d.origin);
        return;
    };
    let mut cfg = d.cfg.clone();
    cfg.extensions = split_list(&d.extensions);
    cfg.variant_extensions = split_list(&d.variants);
    cfg.threads = d.threads.trim().parse().unwrap_or(50).clamp(1, MAX_THREADS);
    cfg.max_depth = d.max_depth.trim().parse().unwrap_or(16).max(1);
    // Blank or 0: no cap.
    cfg.max_requests = d.max_requests.trim().parse().unwrap_or(0);
    cfg.rate_limit = d.rate_limit.trim().parse().unwrap_or(0);
    cfg.time_limit_secs = d.time_limit.trim().parse().unwrap_or(0);
    let mut files = Vec::new();
    let mut dirs = Vec::new();
    let mut sources = Vec::new();
    for (on, name, fb, files_side) in [
        (d.short_files, "Filenames - short", seclists_files(), true),
        (d.long_files, "Filenames - long", seclists_files(), true),
        (d.short_dirs, "Directories - short", seclists_dirs(), false),
        (d.long_dirs, "Directories - long", seclists_dirs(), false),
    ] {
        if on {
            let (w, src) = load_named_list(name, fb);
            sources.push(format!("{name}: {src}"));
            if files_side {
                files.extend(w)
            } else {
                dirs.extend(w)
            }
        }
    }
    for (path, files_side) in [
        (d.custom_files.clone(), true),
        (d.custom_dirs.clone(), false),
    ] {
        if path.trim().is_empty() {
            continue;
        }
        match std::fs::read_to_string(path.trim()) {
            Ok(t) => {
                let w = parse_wordlist(&t);
                if files_side {
                    files.extend(w)
                } else {
                    dirs.extend(w)
                }
            }
            Err(e) => {
                d.status = format!("Failed to open file {}: {e}", path.trim());
                return;
            }
        }
    }
    let origin = d.origin.clone();
    cfg.extensions_except = split_list(&d.extensions_except);
    // What the site map shows: its names, its extensions and its folders
    // (#2459).
    if cfg.test_observed_names || cfg.test_observed_extensions {
        let obs = observed_on_site(&app.shared, &origin, &cfg.start_dir);
        if cfg.test_observed_names {
            files.extend(obs.files);
            dirs.extend(obs.dirs);
            cfg.known_dirs = obs.folders;
        }
        cfg.observed_extensions = obs.extensions;
    }
    let d = &mut app.eng.discovery;
    cfg.file_words = files;
    cfg.dir_words = dirs;
    let start_dir = &cfg.start_dir;
    let admits = not_excluded(app.shared.clone(), https, host.clone(), port, start_dir);
    let send = sender_for(app.shared.clone(), https, host, port);
    d.status = format!(
        "Started on {origin}{} ({})",
        cfg.start_dir,
        sources.join("; ")
    );
    d.cfg = cfg.clone();
    d.added = 0;
    d.sel = None;
    d.run = Some(start(cfg, authority, send, admits));
}

/// Copy new results into the site map (Burp: "Add discovered content to
/// suite site map").
fn add_new_to_site_map(app: &mut crate::App) {
    let Some(run) = app.eng.discovery.run.clone() else {
        return;
    };
    let Some((https, host, port, _)) = parse_origin(&app.eng.discovery.origin) else {
        return;
    };
    let new = match run.found.lock().get(app.eng.discovery.added..) {
        Some(new) if !new.is_empty() => new.to_vec(),
        _ => return,
    };
    let items = site_map_items(&app.shared, https, &host, port, &new);
    app.eng.discovery.added += new.len();
    app.shared.add_crawl_items(items);
    app.target.map_cache_len = usize::MAX;
}

/// The "Discover content" window: configuration, Start/Stop, results table.
pub fn discovery_window(app: &mut crate::App, ctx: &egui::Context) {
    if !app.eng.discovery.open {
        return;
    }
    if app.eng.discovery.add_to_site_map {
        add_new_to_site_map(app);
    }
    let mut open = true;
    let mut start_now = false;
    let title = format!("Discover content | {}", app.eng.discovery.origin);
    // burp.Zrf3 asks before discovering outside the target scope.
    let target_url = format!(
        "{}{}",
        app.eng.discovery.origin, app.eng.discovery.cfg.start_dir
    );
    let out_of_scope = !crate::net::in_scope(&app.shared, &target_url);
    crate::dialog::window(title).default_pos(crate::theme::window_pos(ctx))
        .id(egui::Id::unique("discover_content"))
        .resizable(true)
        .default_width(720.0)
        .default_height(560.0)
        .show_dialog(ctx, &mut open, |ui| {
            let d = &mut app.eng.discovery;
            let running = d.run.as_ref().map(|r| !r.done.load(Ordering::SeqCst)).unwrap_or(false);
            ui.add_enabled_ui(!running, |ui| {
                egui::CollapsingHeader::new("Target").default_open(true).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label("Start directory:");
                        ui.text_edit_singleline(&mut d.cfg.start_dir);
                    });
                    ui.horizontal(|ui| {
                        ui.label("Discover:");
                        ui.radio_value(&mut d.cfg.mode, DiscoverMode::FilesAndDirectories, "Files and directories");
                        ui.radio_value(&mut d.cfg.mode, DiscoverMode::FilesOnly, "Files only");
                        ui.radio_value(&mut d.cfg.mode, DiscoverMode::DirectoriesOnly, "Directories only");
                    });
                    ui.horizontal(|ui| {
                        ui.checkbox(&mut d.cfg.recurse, "Recurse subdirectories");
                        ui.label("Max depth:");
                        ui.add(egui::TextEdit::singleline(&mut d.max_depth).desired_width(40.0));
                    });
                });
                egui::CollapsingHeader::new("Filenames").show(ui, |ui| {
                    ui.checkbox(&mut d.short_files, "Built-in short file list");
                    ui.checkbox(&mut d.long_files, "Built-in long file list");
                    ui.checkbox(&mut d.short_dirs, "Built-in short directory list");
                    ui.checkbox(&mut d.long_dirs, "Built-in long directory list");
                    ui.checkbox(&mut d.cfg.test_observed_names, "Names observed in use on target site");
                    ui.horizontal(|ui| {
                        ui.label("Custom file list:");
                        ui.add(egui::TextEdit::singleline(&mut d.custom_files).desired_width(320.0));
                    });
                    ui.horizontal(|ui| {
                        ui.label("Custom directory list:");
                        ui.add(egui::TextEdit::singleline(&mut d.custom_dirs).desired_width(300.0));
                    });
                });
                egui::CollapsingHeader::new("File extensions").show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label("Test these extensions:");
                        ui.add(egui::TextEdit::singleline(&mut d.extensions).desired_width(320.0));
                    });
                    ui.checkbox(&mut d.cfg.test_no_extension, "Test file stems with no extension");
                    ui.horizontal(|ui| {
                        ui.checkbox(&mut d.cfg.test_variants, "Test these variant extensions on discovered files:");
                        ui.add(egui::TextEdit::singleline(&mut d.variants).desired_width(200.0));
                    });
                    ui.checkbox(&mut d.cfg.test_numbers, "Test numbers next to the number in a discovered file's name");
                    ui.horizontal(|ui| {
                        ui.checkbox(&mut d.cfg.test_observed_extensions, "Test all extensions observed on the site, except:");
                        ui.add(egui::TextEdit::singleline(&mut d.extensions_except).desired_width(240.0));
                    });
                    ui.checkbox(&mut d.cfg.learn_names, "Learn names of results and try them in every folder");
                });
                egui::CollapsingHeader::new("Discovery engine").show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label("Case sensitivity:");
                        ui.radio_value(&mut d.cfg.case, CaseMode::Sensitive, "Sensitive");
                        ui.radio_value(&mut d.cfg.case, CaseMode::Insensitive, "Insensitive");
                        ui.radio_value(&mut d.cfg.case, CaseMode::AutoDetect, "Auto-detect");
                    });
                    ui.horizontal(|ui| {
                        ui.label("Number of discovery threads:");
                        ui.add(egui::TextEdit::singleline(&mut d.threads).desired_width(40.0));
                        ui.label("Request limit (0 = none):");
                        ui.add(egui::TextEdit::singleline(&mut d.max_requests).desired_width(60.0));
                    });
                    ui.horizontal(|ui| {
                        ui.label("Requests per second (0 = no limit):");
                        ui.add(egui::TextEdit::singleline(&mut d.rate_limit).desired_width(50.0));
                        ui.label("Time limit in seconds (0 = none):");
                        ui.add(egui::TextEdit::singleline(&mut d.time_limit).desired_width(50.0));
                    });
                    ui.checkbox(
                        &mut d.cfg.extract_links,
                        "Follow links found in responses (feroxbuster's --extract-links)",
                    );
                    ui.checkbox(&mut d.add_to_site_map, "Add discovered content to suite site map");
                });
            });
            ui.separator();
            if out_of_scope && !running {
                ui.label(egui::RichText::new("This URL is outside the current target scope. Starting will send requests to it.").color(crate::theme::accent()));
            }
            ui.horizontal(|ui| {
                // burp.Zrfz "Discovery session status" toggle.
                if running {
                    if ui.button("Session is running").on_hover_text("Stop the discovery session").clicked()
                        && let Some(r) = &d.run {
                            r.stop.store(true, Ordering::SeqCst);
                        }
                } else if ui.button("Session is not running").on_hover_text("Start the discovery session").clicked() {
                    start_now = true;
                }
                if let Some(r) = &d.run {
                    let cur = r.current.lock().clone();
                    ui.label(format!(
                        "{} | Requests made: {} | Tasks queued: {} | Found: {}{}",
                        if running { "Running" } else { "Finished" },
                        r.sent.load(Ordering::SeqCst),
                        r.queued_dirs.load(Ordering::SeqCst),
                        r.found.lock().len(),
                        if running { format!(" | {cur}") } else { String::new() }
                    ));
                    if let Some(e) = r.error.lock().clone() {
                        ui.label(egui::RichText::new(e).color(crate::theme::ink_faint()));
                    }
                }
            });
            if !d.status.is_empty() {
                ui.label(egui::RichText::new(&d.status).size(11.5).color(crate::theme::ink_dim()));
            }
            ui.separator();
            let run = d.run.clone();
            // Held while the rows are drawn: the messages are not copied.
            let found = run.as_ref().map(|r| r.found.lock());
            let found = found.as_deref().map_or(&[][..], |found| found);
            let columns = [
                Column::new("URL", 420.0),
                Column::new("Type", 90.0),
                Column::new("Status", 70.0),
                Column::right("Length", 90.0),
            ];
            let view = d.table.view();
            let (sel, origin) = (&mut d.sel, &d.origin);
            let order: Vec<usize> = (0..found.len()).collect();
            let mut draw = |&n: &usize, ui: &mut egui::Ui| {
                let f = &found[n];
                let cells = [
                    (0, format!("{origin}{}", f.path), None),
                    (1, if f.is_dir { "Directory" } else { "File" }.to_string(), None),
                    (2, f.status.to_string(), None),
                    (3, f.length.to_string(), None),
                ];
                if table::select_row(ui, &columns, &view, 19.0, *sel == Some(n), &cells) {
                    *sel = Some(n);
                }
            };
            let id = "discover_rows";
            table::table_body(ui, id, &columns, &order, &mut d.table, 19.0, 200.0, &mut draw);
            if let Some(f) = d.sel.and_then(|n| found.get(n)) {
                let mut t = String::from_utf8_lossy(&f.response[..f.response.len().min(8192)]).into_owned();
                egui::ScrollArea::vertical().id_salt("discover_resp").show(ui, |ui| {
                    ui.add(egui::TextEdit::multiline(&mut t).code_editor().desired_width(f32::INFINITY));
                });
            }
        });
    if start_now {
        start_from_ui(app);
    }
    if !open {
        if let Some(r) = &app.eng.discovery.run {
            r.stop.store(true, Ordering::SeqCst);
        }
        app.eng.discovery.open = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    /// A run with nothing excluded.
    fn start(cfg: DiscoveryConfig, host_header: String, send: Sender) -> Arc<Progress> {
        super::start(cfg, host_header, send, Arc::new(|_| true))
    }

    /// A local HTTP server on a random 127.0.0.1 port. `handler` maps a path
    /// to (status, body). Returns the port.
    fn serve(handler: fn(&str) -> (u16, String)) -> u16 {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { continue };
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                    let (st, body) = handler(&path);
                    // A redirect points at the slash form of the path.
                    let loc = if (300..400).contains(&st) {
                        format!("Location: {path}/\r\n")
                    } else {
                        String::new()
                    };
                    let _ = write!(
                        s,
                        "HTTP/1.1 {st} X\r\n{loc}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                });
            }
        });
        port
    }

    fn tcp_sender(port: u16) -> Sender {
        Arc::new(move |req: &[u8]| {
            let fail = |e: std::io::Error| SendFailed(e.to_string());
            let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).map_err(fail)?;
            s.write_all(req).map_err(fail)?;
            let mut out = Vec::new();
            s.read_to_end(&mut out).map_err(fail)?;
            Ok(out)
        })
    }

    fn wait(p: &Arc<Progress>) {
        for _ in 0..500 {
            if p.done.load(Ordering::SeqCst) {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("discovery did not finish");
    }

    /// `send`, and every path it asks for is kept in `asked`.
    fn recording(send: Sender, asked: Arc<std::sync::Mutex<Vec<String>>>) -> Sender {
        Arc::new(move |req: &[u8]| {
            let line = String::from_utf8_lossy(req).into_owned();
            let path = line.split_whitespace().nth(1).unwrap_or("/").to_string();
            asked.lock().unwrap().push(path);
            send(req)
        })
    }

    /// A run of one `png` word whose found names may have numbers next to
    /// them: no variants, and not the bare word.
    fn numbers_cfg(word: &str) -> DiscoveryConfig {
        let mut c = cfg(&[word], &[]);
        c.extensions = vec!["png".into()];
        c.test_no_extension = false;
        c.test_variants = false;
        c
    }

    fn cfg(files: &[&str], dirs: &[&str]) -> DiscoveryConfig {
        DiscoveryConfig {
            file_words: files.iter().map(|s| s.to_string()).collect(),
            dir_words: dirs.iter().map(|s| s.to_string()).collect(),
            extensions: vec!["php".into()],
            variant_extensions: vec!["bak".into()],
            ..Default::default()
        }
    }

    /// Like `serve`, but the handler also sees the method.
    fn serve_m(handler: fn(&str, &str) -> (u16, String)) -> u16 {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { continue };
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let mut it = req.split_whitespace();
                    let method = it.next().unwrap_or("GET").to_string();
                    let path = it.next().unwrap_or("/").to_string();
                    let (st, body) = handler(&method, &path);
                    let sent = if method == "HEAD" { "" } else { body.as_str() };
                    let _ = write!(
                        s,
                        "HTTP/1.1 {st} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sent}",
                        body.len()
                    );
                });
            }
        });
        port
    }

    #[test]
    fn rate_and_time_limits_bound_the_run() {
        let sent = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let n = sent.clone();
        let send: Sender = Arc::new(move |_req: &[u8]| {
            n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(b"HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\n\r\nnope".to_vec())
        });
        let words: Vec<String> = (0..5000).map(|i| format!("w{i}")).collect();
        let words: Vec<&str> = words.iter().map(String::as_str).collect();
        let mut c = cfg(&words, &[]);
        c.rate_limit = 40;
        c.time_limit_secs = 1;
        let t0 = std::time::Instant::now();
        let p = start(c, "example.test".into(), send);
        wait(&p);
        let took = t0.elapsed();
        let n = sent.load(std::sync::atomic::Ordering::SeqCst);
        assert!(took < std::time::Duration::from_secs(4), "{took:?}");
        // About 40 requests in one second, never the whole list.
        assert!((10..=60).contains(&n), "{n} requests");
        assert!(
            p.error
                .lock()
                .as_deref()
                .unwrap_or("")
                .contains("Time limit")
        );
    }

    #[test]
    fn head_first_falls_back_to_get_and_keeps_a_get_as_evidence() {
        // HEAD is refused everywhere but on /index.php, which answers HEAD.
        let port = serve_m(|m, p| match (m, p) {
            ("HEAD", "/index.php") => (200, "index page".into()),
            ("HEAD", _) => (405, String::new()),
            ("GET", "/admin.php") | ("GET", "/index.php") => (200, "hello admin".into()),
            _ => (404, "nope".into()),
        });
        let mut c = cfg(&["admin", "index", "missing"], &[]);
        c.head_first = true;
        c.test_variants = false;
        c.test_numbers = false;
        let p = start(c, format!("127.0.0.1:{port}"), tcp_sender(port));
        wait(&p);
        let found = p.found.lock().clone();
        let paths: Vec<&str> = found.iter().map(|f| f.path.as_str()).collect();
        assert!(paths.contains(&"/admin.php"), "{paths:?}");
        assert!(paths.contains(&"/index.php"), "{paths:?}");
        assert!(!paths.iter().any(|p| p.contains("missing")), "{paths:?}");
        for f in &found {
            assert!(
                f.request.starts_with(b"GET "),
                "evidence for {} is a GET",
                f.path
            );
            assert!(
                f.response.ends_with(b"hello admin") || f.response.ends_with(b"index page"),
                "{}",
                f.path
            );
        }
    }

    #[test]
    fn filters_hide_results_but_hidden_directories_are_still_walked() {
        let port = serve(|p| match p {
            "/admin.php" => (200, "12345".into()),
            "/login.php" => (200, "a longer login page".into()),
            "/secret/" => (403, "forbidden".into()),
            "/secret/admin.php" => (200, "the key".into()),
            _ => (404, "nope".into()),
        });
        let mut c = cfg(&["admin", "login"], &["secret"]);
        c.test_variants = false;
        c.test_numbers = false;
        c.test_no_extension = false;
        c.hide_status = vec![403];
        c.hide_lengths = vec![5];
        let p = start(c.clone(), format!("127.0.0.1:{port}"), tcp_sender(port));
        wait(&p);
        let mut paths: Vec<String> = p.found.lock().iter().map(|f| f.path.clone()).collect();
        paths.sort();
        assert_eq!(paths, vec!["/login.php", "/secret/admin.php"]);
        assert!(passes_filters(
            Sig {
                status: 200,
                length: 7
            },
            &c
        ));
        c.match_status = vec![301];
        assert!(!passes_filters(
            Sig {
                status: 200,
                length: 7
            },
            &c
        ));
        assert!(head_refused(405) && head_refused(501) && head_refused(0) && !head_refused(404));
    }

    #[test]
    fn links_in_results_are_followed_within_the_start_directory() {
        // /app/index.php links to a file and a directory no word list has.
        let port = serve(|p| {
            match p {
            "/app/index.php" => (
                200,
                "<a href='hidden/deep.php?x=1'>x</a> <img src=\"/app/img/logo.png\"> \
                 <a href=\"https://elsewhere.test/app/no.php\">o</a> <a href=\"/other/out.php\">o</a>"
                    .into(),
            ),
            "/app/hidden/" => (403, "forbidden".into()),
            "/app/hidden/deep.php" => (200, "deep page".into()),
            "/app/img/" => (403, "forbidden".into()),
            "/app/img/logo.png" => (200, "PNG....".into()),
            "/other/out.php" => (200, "outside".into()),
            _ => (404, "nope".into()),
        }
        });
        let mut c = cfg(&["index"], &[]);
        c.start_dir = "/app/".into();
        c.test_variants = false;
        c.test_numbers = false;
        c.extract_links = true;
        let p = start(c, format!("127.0.0.1:{port}"), tcp_sender(port));
        wait(&p);
        let mut paths: Vec<String> = p.found.lock().iter().map(|f| f.path.clone()).collect();
        paths.sort();
        assert_eq!(
            paths,
            vec![
                "/app/hidden/",
                "/app/hidden/deep.php",
                "/app/img/",
                "/app/img/logo.png",
                "/app/index.php"
            ]
        );
    }

    #[test]
    fn link_extraction_resolves_and_keeps_to_the_host() {
        let resp = b"HTTP/1.1 200 OK\r\n\r\n<A HREF=\"../up/a.js#f\">a</A> <form action=go.php> \
            <script src='//h:1/s/b.js'></script> http://h:1/abs/c.txt, javascript:void(0) \
            <a href=\"mailto:x@y\">m</a> <a href=\"//other/x\">x</a>";
        assert_eq!(
            extract_links(resp, "h:1", "/dir/page.html"),
            vec!["/abs/c.txt", "/dir/go.php", "/s/b.js", "/up/a.js"]
        );
        let robots = b"HTTP/1.1 200 OK\r\n\r\nUser-agent: *\nDisallow: /private/\nAllow: /pub*\nDisallow: /\n";
        assert_eq!(
            extract_links(robots, "h", "/robots.txt"),
            vec!["/private/", "/pub"]
        );
        assert_eq!(parent_dir("/a/b/", true), "/a/");
        assert_eq!(parent_dir("/a/x.php", false), "/a/");
        assert_eq!(parent_dir("/x.php", false), "/");
    }

    #[test]
    fn a_redirect_to_the_slash_form_is_walked_and_spaces_are_encoded() {
        assert!(redirects_to_dir(
            b"HTTP/1.1 307 X\r\nLocation: /fu/\r\n\r\n",
            "/fu",
            "h"
        ));
        assert!(redirects_to_dir(
            b"HTTP/1.1 301 X\r\nlocation: http://h/fu/?a\r\n\r\n",
            "/fu",
            "h"
        ));
        assert!(redirects_to_dir(
            b"HTTP/1.1 302 X\r\nLocation: fu/\r\n\r\n",
            "/fu",
            "h"
        ));
        assert!(!redirects_to_dir(
            b"HTTP/1.1 302 X\r\nLocation: /login\r\n\r\n",
            "/fu",
            "h"
        ));
        assert!(!redirects_to_dir(
            b"HTTP/1.1 302 X\r\nLocation: http://evil/fu/\r\n\r\n",
            "/fu",
            "h"
        ));
        assert_eq!(encode_word("About Us#1"), "About%20Us%231");
        assert_eq!(encode_word("a%20b"), "a%20b");
        // `/fu` redirects to `/fu/`, which is a 404 itself but holds a file.
        let port = serve(|p| match p {
            "/fu" => (307, String::new()),
            "/fu/upload.php" => (200, "upload form".into()),
            _ => (404, "nope".into()),
        });
        let mut c = cfg(&["fu", "upload"], &[]);
        c.test_variants = false;
        c.test_numbers = false;
        let p = start(c, format!("127.0.0.1:{port}"), tcp_sender(port));
        wait(&p);
        let paths: Vec<String> = p.found.lock().iter().map(|f| f.path.clone()).collect();
        assert!(paths.contains(&"/fu/upload.php".to_string()), "{paths:?}");
    }

    #[test]
    fn bundled_word_lists_load_and_defaults_have_no_cap() {
        assert!(seclists_dirs().len() > 29_000 && seclists_dirs().contains(&"admin"));
        assert!(seclists_files().len() > 17_000);
        let c = DiscoveryConfig::default();
        assert_eq!((c.threads, c.max_requests), (50, 0));
        assert_eq!((c.rate_limit, c.time_limit_secs), (0, 0));
    }

    #[test]
    fn defaults_follow_burp_dialog() {
        let c = DiscoveryConfig::default();
        assert_eq!(c.mode, DiscoverMode::FilesAndDirectories);
        assert!(c.recurse);
        assert_eq!(c.max_depth, 16);
        assert_eq!(c.case, CaseMode::AutoDetect);
    }

    #[test]
    fn candidates_respect_mode_extensions_and_case() {
        let mut c = cfg(&["Admin", "admin"], &["Files"]);
        let all = candidates("/x/", &c, false);
        assert_eq!(
            all,
            vec![
                ("/x/Files/".to_string(), true),
                ("/x/Admin".to_string(), false),
                ("/x/Admin.php".to_string(), false),
                ("/x/admin".to_string(), false),
                ("/x/admin.php".to_string(), false),
            ]
        );
        assert_eq!(candidates("/x/", &c, true).len(), 3);
        c.mode = DiscoverMode::DirectoriesOnly;
        assert_eq!(
            candidates("/", &c, false),
            vec![("/Files/".to_string(), true)]
        );
        c.mode = DiscoverMode::FilesOnly;
        c.test_no_extension = false;
        assert_eq!(
            candidates("/", &c, true),
            vec![("/admin.php".to_string(), false)]
        );
        assert_eq!(
            variants("/a.php", &DiscoveryConfig::default())[..2],
            ["/a.php.bak".to_string(), "/a.php.old".to_string()]
        );
    }

    #[test]
    fn discovers_files_dirs_variants_and_recurses_on_local_server() {
        let port = serve(|p| match p {
            "/admin/" => (200, "admin dir".into()),
            "/admin/config.php" => (200, "<?php secret".into()),
            "/admin/config.php.bak" => (200, "backup!".into()),
            "/login.php" => (200, "login form".into()),
            _ => (404, "nope".into()),
        });
        let mut c = cfg(&["login", "config"], &["admin", "static"]);
        // Results are listed as they are found: one thread fixes the order.
        c.threads = 1;
        let p = start(c, format!("127.0.0.1:{port}"), tcp_sender(port));
        wait(&p);
        let found: Vec<(String, bool)> = p
            .found
            .lock()
            .iter()
            .map(|f| (f.path.clone(), f.is_dir))
            .collect();
        assert_eq!(
            found,
            vec![
                ("/admin/".to_string(), true),
                ("/login.php".to_string(), false),
                ("/admin/config.php".to_string(), false),
                ("/admin/config.php.bak".to_string(), false),
            ]
        );
        let f = &p.found.lock()[0];
        assert!(String::from_utf8_lossy(&f.request).starts_with(&format!(
            "GET /admin/ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
        )));
        assert_eq!(f.status, 200);
    }

    /// The site the site map knows sends `/a/report.do`: its extension and
    /// its folder are used, so the report in the other folder is found, and
    /// no path is asked for twice (#2459).
    #[test]
    fn the_site_map_teaches_an_extension_and_a_folder() {
        fn handler(p: &str) -> (u16, String) {
            match p {
                "/a/" | "/b/" | "/a/report.do" | "/b/report.do" => (200, p.to_string()),
                _ => (404, "nope".into()),
            }
        }
        let port = serve(handler);
        let origin = format!("http://127.0.0.1:{port}");
        let shared = crate::net::Shared::in_memory();
        shared.add_crawl_items([crate::net::HistEntry {
            host: "127.0.0.1".into(),
            port,
            path: "/a/report.do".into(),
            status: "200".into(),
            ..Default::default()
        }]);
        let obs = observed_on_site(&shared, &origin, "/");
        let mut c = cfg(&["report"], &["b"]);
        c.extensions = Vec::new();
        c.test_variants = false;
        c.test_numbers = false;
        c.observed_extensions = obs.extensions;
        c.known_dirs = obs.folders;
        let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
        let p = start(
            c,
            format!("127.0.0.1:{port}"),
            recording(tcp_sender(port), asked.clone()),
        );
        wait(&p);
        let mut paths: Vec<String> = p.found.lock().iter().map(|f| f.path.clone()).collect();
        paths.sort();
        assert_eq!(paths, ["/a/report.do", "/b/", "/b/report.do"]);
        let asked = asked.lock().unwrap().clone();
        for path in ["/a/report.do", "/b/report.do"] {
            assert_eq!(asked.iter().filter(|p| *p == path).count(), 1, "{asked:?}");
        }
    }

    #[test]
    fn the_numbers_next_to_a_found_number_are_tried_once_each() {
        let port = serve(|p| match p {
            "/img05.png" | "/img06.png" | "/img07.png" | "/img08.png" | "/img09.png" => {
                (200, format!("photo {p}"))
            }
            _ => (404, "nope".into()),
        });
        let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
        let p = start(
            numbers_cfg("img07"),
            format!("127.0.0.1:{port}"),
            recording(tcp_sender(port), asked.clone()),
        );
        wait(&p);
        let mut paths: Vec<String> = p.found.lock().iter().map(|f| f.path.clone()).collect();
        paths.sort();
        assert_eq!(
            paths,
            vec![
                "/img05.png",
                "/img06.png",
                "/img07.png",
                "/img08.png",
                "/img09.png"
            ]
        );
        // Each name of the series is asked for once. (The control request is
        // asked again, to see that the server still answers as it did.)
        let asked = asked.lock().unwrap().clone();
        let mut names: Vec<&String> = asked.iter().filter(|p| p.ends_with(".png")).collect();
        let count = names.len();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), count, "a name was asked twice: {asked:?}");
    }

    #[test]
    fn a_page_for_every_name_gives_no_numbers() {
        // Every name gets the same page (a single-page app), so `img07.png`
        // is no result and its neighbours are not tried.
        let port = serve(|_| (200, "<html>app shell</html>".into()));
        let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
        let p = start(
            numbers_cfg("img07"),
            format!("127.0.0.1:{port}"),
            recording(tcp_sender(port), asked.clone()),
        );
        wait(&p);
        let found = p.found.lock().len();
        assert_eq!(found, 0);
        let asked = asked.lock().unwrap().clone();
        assert!(asked.iter().any(|a| a == "/img07.png"), "{asked:?}");
        assert!(!asked.iter().any(|a| a == "/img06.png"), "{asked:?}");
    }

    #[test]
    fn one_series_of_numbers_stops_after_200_neighbours() {
        /// `/shot` and digits and `.png`: a series that never ends.
        fn photo(p: &str) -> (u16, String) {
            let number = p.strip_prefix("/shot").and_then(|n| n.strip_suffix(".png"));
            match number {
                Some(n) if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => {
                    (200, format!("photo {p}"))
                }
                _ => (404, "nope".into()),
            }
        }
        let port = serve(photo);
        let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
        let p = start(
            numbers_cfg("shot07"),
            format!("127.0.0.1:{port}"),
            recording(tcp_sender(port), asked.clone()),
        );
        wait(&p);
        let number_name = |path: &str| {
            path.strip_prefix("/shot")
                .and_then(|n| n.strip_suffix(".png"))
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        };
        let asked = asked.lock().unwrap().clone();
        let mut neighbours: Vec<&String> = asked.iter().filter(|p| number_name(p)).collect();
        neighbours.sort();
        neighbours.dedup();
        assert_eq!(
            neighbours.len(),
            MAX_NUMBER_NEIGHBOURS + 1,
            "with the word list's own name"
        );
        assert_eq!(
            p.found.lock().len(),
            MAX_NUMBER_NEIGHBOURS + 1,
            "every neighbour answers"
        );
    }

    #[test]
    fn numbers_are_not_tried_when_turned_off() {
        let port = serve(|p| match p {
            "/img05.png" | "/img06.png" | "/img07.png" | "/img08.png" | "/img09.png" => {
                (200, format!("photo {p}"))
            }
            _ => (404, "nope".into()),
        });
        let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut c = numbers_cfg("img07");
        c.test_numbers = false;
        let p = start(
            c,
            format!("127.0.0.1:{port}"),
            recording(tcp_sender(port), asked.clone()),
        );
        wait(&p);
        let paths: Vec<String> = p.found.lock().iter().map(|f| f.path.clone()).collect();
        assert_eq!(paths, vec!["/img07.png"]);
        let asked = asked.lock().unwrap().clone();
        for neighbour in ["/img05.png", "/img06.png", "/img08.png", "/img09.png"] {
            assert!(!asked.iter().any(|a| a == neighbour), "{asked:?}");
        }
    }

    #[test]
    fn a_blocking_and_a_dead_server_end_the_run_with_a_reason() {
        // The site answers 404 until a firewall answers everything with 403.
        let count = std::sync::atomic::AtomicUsize::new(0);
        let blocks: Sender = std::sync::Arc::new(move |_: &[u8]| {
            let head = if count.fetch_add(1, Ordering::SeqCst) < 20 {
                "404 Not Found"
            } else {
                "403 Forbidden"
            };
            Ok(format!("HTTP/1.1 {head}\r\n\r\n").into_bytes())
        });
        let names: Vec<String> = (0..200).map(|i| format!("n{i}")).collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let p = start(cfg(&names, &[]), "h.test".into(), blocks);
        wait(&p);
        assert!(p.found.lock().is_empty(), "{:?}", p.found.lock().len());
        let why = p.error.lock().clone().unwrap_or_default();
        assert!(why.contains("status 403 now"), "{why}");

        let dead: Sender =
            std::sync::Arc::new(|_: &[u8]| Err(SendFailed("connection refused".into())));
        let p = start(cfg(&names, &[]), "h.test".into(), dead);
        wait(&p);
        assert!(p.unanswered.load(Ordering::SeqCst));
        assert!(p.sent.load(Ordering::SeqCst) < 100);
        let why = p.error.lock().clone().unwrap_or_default();
        assert!(why.contains("connection refused"), "{why}");
    }

    #[test]
    fn catch_all_server_reports_nothing() {
        // Every path answers 200 with the same page (Juice Shop style SPA).
        let port = serve(|_| (200, "<html>app shell</html>".into()));
        let p = start(
            cfg(&["login", "config"], &["admin"]),
            format!("127.0.0.1:{port}"),
            tcp_sender(port),
        );
        wait(&p);
        assert!(p.found.lock().is_empty());
    }

    #[test]
    fn request_cap_and_depth_limit_bound_the_run() {
        let port = serve(|p| {
            if p.ends_with("/a/") {
                (200, "dir".into())
            } else {
                (404, String::new())
            }
        });
        let mut c = cfg(&[], &["a"]);
        c.max_depth = 3;
        let p = start(c.clone(), format!("127.0.0.1:{port}"), tcp_sender(port));
        wait(&p);
        let paths: Vec<String> = p.found.lock().iter().map(|f| f.path.clone()).collect();
        assert_eq!(paths, vec!["/a/", "/a/a/", "/a/a/a/"]);
        c.max_depth = 16;
        c.max_requests = 7;
        let p = start(c, format!("127.0.0.1:{port}"), tcp_sender(port));
        wait(&p);
        assert_eq!(p.sent.load(Ordering::SeqCst), 7);
        assert!(p.error.lock().as_deref().unwrap_or("").contains("cap"));
    }

    #[test]
    fn origin_parsing_and_observed_names() {
        assert_eq!(
            parse_origin("https://shop.local:8443"),
            Some((true, "shop.local".into(), 8443, "shop.local:8443".into()))
        );
        assert_eq!(
            parse_origin("http://a.b"),
            Some((false, "a.b".into(), 80, "a.b".into()))
        );
        let e = crate::net::HistEntry {
            host: "a.b".into(),
            port: 80,
            path: "/api/v1/users.json?x=1".into(),
            ..Default::default()
        };
        let (files, dirs) = observed_names(&[e], "http://a.b");
        assert_eq!(files, vec!["users"]);
        assert_eq!(dirs, vec!["api", "v1"]);
    }

    #[test]
    fn wordlist_parsing_drops_blanks_and_comments() {
        assert_eq!(parse_wordlist("a\n\n# c\n b \r\n"), vec!["a", "b"]);
    }
}
