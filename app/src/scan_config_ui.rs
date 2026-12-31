//! The scan configuration editor, shared by Settings and the scan
//! configuration library. A module of its own so the library does not
//! depend on the Settings window (the module graph must stay acyclic).

use crate::theme;
use eframe::egui::{self, RichText, Ui};
use webprobe_core::scan::KB_ISSUE_TYPES;

/// The switches of `scanner.audit_optimization`.
fn optimization_switches(ui: &mut egui::Ui, o: &mut crate::scan_config::AuditOptimization) {
    ui.checkbox(
        &mut o.follow_redirections,
        "Follow redirections where necessary",
    );
    ui.checkbox(
        &mut o.consolidate_passive_issues,
        "Consolidate frequently occurring passive issues",
    );
    ui.checkbox(
        &mut o.skip_ineffective_checks,
        "Skip checks unlikely to be effective due to insertion point's base value",
    );
    ui.checkbox(
        &mut o.parallel_crawl_and_audit,
        "Check pages passively while the crawl goes on",
    )
    .on_hover_text("The passive checks send nothing. With them beside the crawl the first issues are there within seconds. Off: nothing is checked before the whole crawl has ended.");
}

/// The scan configuration editor (crawl limits, issues reported, insertion
/// point types, audit checks), used by Settings > Scanner and by the
/// configuration library's New / Edit. `salt` keeps widget ids apart.
pub(crate) fn scan_config_editor(
    ui: &mut Ui,
    config: &mut crate::scan_config::ScanConfig,
    salt: &str,
) {
    // Burp's crawl settings (CrawlDefaults.json) for "Crawl and audit".
    ui.label(
        RichText::new("Crawl limits")
            .strong()
            .size(13.5)
            .color(theme::ink()),
    );
    ui.horizontal(|ui| {
        ui.label("Maximum link depth");
        ui.add(egui::DragValue::new(&mut config.crawl.max_depth).range(1..=50));
        ui.add_space(16.0);
        ui.label("Maximum unique locations");
        ui.add(egui::DragValue::new(&mut config.crawl.max_locations).range(1..=100_000));
    });
    hidden_links_row(ui, &mut config.crawl.hidden_links);
    ui.horizontal(|ui| {
        ui.label("Crawl strategy");
        egui::ComboBox::from_id_salt("crawl_strategy")
            .selected_text(config.crawl.strategy.clone())
            .show_ui(ui, |ui| {
                for v in ["fastest", "faster", "normal", "more complete", "most complete"] {
                    ui.selectable_value(&mut config.crawl.strategy, v.to_string(), v);
                }
            })
            .response
            .on_hover_text("Fastest: static crawl only, no browser-driven crawl and no session upkeep (for static sites). Faster and Normal crawl as WebProbe's default does. More complete and Most complete tell pages of one path apart by parameter values (overloaded URLs such as index.php?action=...), so they fetch more pages.");
    });
    ui.horizontal(|ui| {
        ui.label("Maximum crawl time (minutes, 0 = none)");
        ui.add(egui::DragValue::new(&mut config.crawl.max_minutes).range(0..=100_000));
        ui.add_space(16.0);
        ui.label("Maximum request count (0 = none)");
        ui.add(egui::DragValue::new(&mut config.crawl.max_requests).range(0..=10_000_000));
    });
    ui.horizontal(|ui| {
        ui.checkbox(&mut config.crawl.robots, "Request robots.txt");
        ui.checkbox(&mut config.crawl.sitemap, "Request sitemap.xml");
    });
    ui.checkbox(
        &mut config.crawl.api_definitions,
        "Parse API definitions",
    )
    .on_hover_text("Look for an OpenAPI or Swagger definition on each site, and request and audit the operations of one that is found. PUT, PATCH and DELETE operations are sent only with \"Send PUT, PATCH and DELETE requests\" on; otherwise the task's log names them.");
    ui.checkbox(
        &mut config.crawl.pointer_elements,
        "Click everything the mouse pointer shows as clickable",
    )
    .on_hover_text("The browser clicks buttons, menu items and whatever a script listens for a click on. With this it also clicks elements that only the pointer marks, on pages where one listener serves them all. The crawl takes longer.");
    ui.checkbox(
        &mut config.crawl.other_hosts,
        "Load what pages need from other hosts",
    )
    .on_hover_text("Scripts, styles and data that a page asks for from hosts outside the target scope, such as a CDN. Only requests that read are sent, and no page of such a host is opened, crawled or audited. Off, such a page may show nothing to crawl; the event log names the hosts. Hosts in the target scope are always reached.");
    ui.checkbox(&mut config.crawl.submit_forms, "Submit forms")
        .on_hover_text("Submit the forms of each page, filled in and as they are, once with each button that does not delete something. Off, the crawl changes less on the site and finds less: pages behind a form are missed. A given login is still used.");
    ui.horizontal(|ui| {
        ui.label("User-Agent");
        ui.add(
            egui::TextEdit::singleline(&mut config.crawl.user_agent)
                .hint_text("WebProbe's own")
                .desired_width(360.0),
        )
        .on_hover_text("Sent with the crawl's requests, and with the audit's requests made from them. For a client who wants to tell the test apart in the logs. A session handling rule that sets the header goes first.");
    });
    ui.checkbox(
        &mut config.crawl.login_failures,
        "Try login forms with a made-up name",
    )
    .on_hover_text("Submit each login form with a random name and password, to see and audit what a failed login answers. Turn it off where failed logins raise an alarm or block the address. A given login is still used.");
    ui.checkbox(
        &mut config.crawl.self_register,
        "Sign up for an account when no login is given",
    )
    .on_hover_text("Where a site has a sign-up form, make an account with a made-up name and an example.com address, and crawl and audit signed in with it. Skipped with a login, session cookies or cookies for the host in the cookie jar. The account stays on the site; the event log names it.");
    ui.checkbox(
        &mut config.crawl.discover_content,
        "Discover content before crawling (WebProbe)",
    )
    .on_hover_text("Brute-force the commonest file and directory names on each start URL's site (feroxbuster style) and crawl what is found too. Burp does not do this.");
    ui.checkbox(
        &mut config.crawl.discover_params,
        "Guess hidden parameters before auditing (WebProbe)",
    )
    .on_hover_text("Try thousands of common query parameter names on each crawled page (Param Miner / x8 style) and audit the names that change the answer. Burp does not do this.");
    ui.checkbox(
        &mut config.crawl.extended_links,
        "Extended link discovery (WebProbe)",
    )
    .on_hover_text("The static crawl also follows srcset and data-* attributes, routes and endpoints named in scripts as it goes, source maps, URLs in JSON answers and well-known files such as security.txt and openapi.json (Katana style).");
    ui.horizontal(|ui| {
        ui.label("JavaScript crawl engine");
        const AUTO: &str = "Automatic (Obscura if installed, else Chromium)";
        let shown = if config.crawl.engine.is_empty() {
            AUTO.to_string()
        } else {
            config.crawl.engine.clone()
        };
        egui::ComboBox::from_id_salt(("crawl_engine", salt))
            .selected_text(shown)
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut config.crawl.engine, String::new(), AUTO);
                for e in webprobe_core::headless::engines().iter() {
                    let label = if e.binary().is_some() {
                        e.name().to_string()
                    } else {
                        format!("{} (not installed)", e.name())
                    };
                    ui.selectable_value(&mut config.crawl.engine, e.name().to_string(), label);
                }
            });
    });
    ui.add_space(8.0);
    issues_reported_editor(ui, config);
    ui.add_space(8.0);
    ui.label(
        RichText::new("Insertion point types")
            .strong()
            .size(13.5)
            .color(theme::ink()),
    );
    ui.horizontal_wrapped(|ui| {
        for t in &crate::scan_config::INSERTION_TYPES {
            let key = t.key;
            let mut on = config.insertion_enabled(key);
            if ui.checkbox(&mut on, t.label).changed() {
                if on {
                    config.disabled_insertion.remove(key);
                } else {
                    config.disabled_insertion.insert(key.to_string());
                }
            }
        }
        let key = crate::scan_config::NESTED_KEY;
        let mut on = config.insertion_enabled(key);
        if ui
            .checkbox(&mut on, crate::scan_config::NESTED_LABEL)
            .changed()
        {
            if on {
                config.disabled_insertion.remove(key);
            } else {
                config.disabled_insertion.insert(key.to_string());
            }
        }
        ui.checkbox(
            &mut config.all_array_elements,
            "Create insertion points for all array elements",
        )
        .on_hover_text("Off: only the first five elements of a JSON array are attacked.");
    });
    ui.add_space(8.0);
    section(ui, "Audit optimization");
    optimization_switches(ui, &mut config.audit_optimization);
    ui.checkbox(&mut config.maintain_session, "Maintain session")
        .on_hover_text("With an application login: each crawled item is audited with the current session, and when the session is lost during an item's audit the scan logs in again and audits the item once more. Costs one request per item.");
    ui.horizontal(|ui| {
        ui.label("Maximum crawl and audit time (minutes, 0 = no limit)");
        ui.add(egui::DragValue::new(&mut config.max_task_minutes).range(0..=100_000));
    });
    ui.add_space(8.0);
    section(ui, "Modifying parameter locations");
    let m = &mut config.param_moves;
    ui.checkbox(&mut m.url_to_body, "URL to body");
    ui.checkbox(&mut m.url_to_cookie, "URL to cookie");
    ui.checkbox(&mut m.body_to_url, "Body to URL");
    ui.checkbox(&mut m.body_to_cookie, "Body to cookie");
    ui.checkbox(&mut m.cookie_to_url, "Cookie to URL");
    ui.checkbox(&mut m.cookie_to_body, "Cookie to body");
    ui.add_space(8.0);
    frequent_points_editor(ui, &mut config.frequent_points);
    ui.add_space(8.0);
    error_handling_editor(ui, config, salt);
    ui.add_space(8.0);
    // S-04: off unless turned on, as Burp's "use static analysis" is.
    ui.checkbox(&mut config.static_js, "Use static JavaScript analysis")
        .on_hover_text("Reads the JavaScript of each scanned page for flows from a source such as location.hash to a sink such as innerHTML, without running it, and reports them as the DOM-based issue types. Findings are not confirmed by execution, and the order in which statements run is not checked, so some are false positives.");
    ui.add_enabled_ui(config.static_js, |ui| {
        ui.horizontal(|ui| {
            ui.label("Maximum static analysis time per item (seconds)");
            ui.add(
                egui::DragValue::new(&mut config.static_js_seconds)
                    .range(0..=webprobe_core::scan_config::MAX_STATIC_JS_SECONDS),
            )
            .on_hover_text("How long the static analysis may work on one response, parsing included. What it found before the time ran out is reported. 0 runs no static analysis. Burp's default is 30.");
        });
    });
    ui.checkbox(&mut config.dynamic_js.on, "Use dynamic JavaScript analysis")
        .on_hover_text("The DOM-based checks load each scanned HTML page that has script in Chromium with probe values in its URL and watch the page's sinks. Needs Chromium.");
    ui.add_enabled_ui(config.dynamic_js.on, |ui| {
        ui.horizontal(|ui| {
            ui.label("Maximum dynamic analysis time per item (seconds)");
            ui.add(
                egui::DragValue::new(&mut config.dynamic_js.seconds)
                    .range(0..=webprobe_core::scan_config::MAX_STATIC_JS_SECONDS),
            )
            .on_hover_text("0 runs no dynamic analysis. Burp's default is 30; WebProbe watches a page for at most 2.5 s within it.");
        });
        ui.checkbox(&mut config.stored_dom, "Report stored DOM-based variants (sends a token in your session)")
            .on_hover_text("Off by default. On, each DOM probe first requests the page with a random token in the audited session, so a page that later embeds it is reported as the stored DOM-based issue. That request can change server-side state (logs, search history, saved items).");
        ui.horizontal(|ui| {
            ui.label("Password reset test mailbox");
            ui.add(
                egui::TextEdit::singleline(&mut config.reset_mailbox)
                    .hint_text("https://app.test/mailbox?to={identity}")
                    .desired_width(320.0),
            )
            .on_hover_text("WebProbe extra checks only. A URL whose {identity} is replaced by the account a password reset request names, answering with the messages sent to it. With it set, the reset flow checks follow the mailed link: token predictability, entropy, expiry and reuse, poisoning, plain-HTTP links and Referer leaks. The reuse probe sets that account's password, so use it only with a test application's inbox.");
        });
    });
    ui.add_space(4.0);
    ui.checkbox(
        &mut config.parallel_timing,
        "Time-based probes beside other requests (WebProbe)",
    )
    .on_hover_text("A time-based probe whose answer is late is sent again with the host to itself, and so are the probes that confirm it, so that load does not skew the measurement. With this on, those too go beside the host's other scan requests. Leave it off for a slow or fragile target. To an HTTP/2 server those requests are then streams on the probe's own connection; an Intruder attack on the same host shares that connection too.");
    ui.checkbox(
        &mut config.desync_checks,
        "Request smuggling and desync checks (can disturb other users)",
    )
    .on_hover_text("Off by default. These checks leave a connection waiting, a stray byte or a second request behind. On a server that shares its connections, another user's request can then fail or get the wrong answer. Turn this on for a target that nobody else uses, or when the rules of the test allow it. Smuggling probe, on a single request, runs without this setting.");
    ui.checkbox(
        &mut config.write_methods,
        "Send PUT, PATCH and DELETE requests (can change or delete data)",
    )
    .on_hover_text("Off by default. With this on, a scan sends the PUT, PATCH and DELETE operations of an API definition it finds, many times over with payloads, and runs the check that uploads a file with PUT. Use it on a target whose data may be lost. A request that you scan yourself keeps its method without this setting.");
    ui.checkbox(&mut config.reuse_connections, "Reuse connections")
        .on_hover_text("On by default on Linux. A scan sends its next request to a host over a connection that is still open, which saves a handshake for each request. Timed probes and malformed requests keep a connection of their own. When a server closes such connections early or serves few at a time, the scan goes back to one for each request. On Windows and macOS some servers answer slowly on a reused connection, so it is off there. Off, the project's HTTP/1 keep-alive setting decides.");
    ui.add_space(8.0);
    ui.horizontal(|ui| {
        ui.label(
            RichText::new("Audit checks")
                .strong()
                .size(13.5)
                .color(theme::ink()),
        );
        if ui.small_button("Select all").clicked() {
            config.disabled_checks.clear();
        }
        if ui.small_button("Select none").clicked() {
            config.disabled_checks = crate::scan::check_catalogue()
                .into_iter()
                .map(|(id, _, _)| id.to_string())
                .collect();
        }
    });
    ui.label(RichText::new("Checks per insertion point, then per request or host, then the passive checks. A check that is off does not run and reports nothing.").size(12.0).color(theme::ink_faint()));
    egui::Grid::new(("scan_checks", salt))
        .striped(crate::ui_prefs::striped())
        .num_columns(3)
        .spacing([12.0, 2.0])
        .show(ui, |ui| {
            for (id, issue, scope) in crate::scan::check_catalogue() {
                let mut on = config.check_enabled(id);
                // Its own switch above decides first.
                let held = config.held_back_by(id);
                let mut tick =
                    ui.add_enabled(held.is_none(), egui::Checkbox::without_text(&mut on));
                if let Some(setting) = held {
                    tick =
                        tick.on_disabled_hover_text(format!("Turn on \"{setting}\" above first"));
                }
                if tick.changed() {
                    if on {
                        config.disabled_checks.remove(id);
                    } else {
                        config.disabled_checks.insert(id.to_string());
                    }
                }
                ui.label(RichText::new(issue).size(12.5).color(theme::ink()));
                // The id names the method, which tells apart checks reporting the
                // same issue (error-based and boolean SQL injection, say).
                let method = id
                    .trim_start_matches("active.")
                    .trim_start_matches("passive.")
                    .replace('-', " ");
                let label = ui.label(
                    RichText::new(format!("{method} \u{b7} {scope}"))
                        .size(12.0)
                        .color(theme::ink_faint()),
                );
                if let Some(note) = crate::scan::check_note(id) {
                    label.on_hover_text(&note);
                    ui.end_row();
                    ui.label("");
                    ui.label(RichText::new(note).size(11.5).color(crate::theme::warn()));
                    ui.label("");
                }
                ui.end_row();
            }
        });
}

/// The switch for the checks Burp does not have. It belongs to the project,
/// not to a scan configuration.
pub(crate) fn extra_checks(ui: &mut Ui, shared: &webprobe_core::net::Shared) {
    use std::sync::atomic::Ordering;
    let mut on = shared.scan_cfg.extra_checks.load(Ordering::SeqCst);
    if ui
        .checkbox(&mut on, "WebProbe extra checks")
        .on_hover_text("Also run checks Burp does not have: passive (missing CSP, Referrer-Policy, version banners, ...) and active (reflected DOM canary, stored echo, TRACE echo, OPTIONS methods, header reflection). Off: a scan sends and reports what Burp's would.")
        .changed()
    {
        shared.scan_cfg.extra_checks.store(on, Ordering::SeqCst);
    }
}

fn hidden_links_row(ui: &mut Ui, most: &mut usize) {
    ui.horizontal(|ui| {
        ui.label("Maximum hidden links to follow (0 = none)");
        ui.add(egui::DragValue::new(most).range(0..=100_000));
    })
    .response
    .on_hover_text("When the crawl has followed every link, it asks for the addresses that only comments and scripts name. Addresses that sign out or delete are left out.");
}

fn section(ui: &mut Ui, title: &str) {
    ui.label(RichText::new(title).strong().size(13.5).color(theme::ink()));
}

/// Burp's "Handling frequent insertion points"
/// (`scanner.frequently_occurring_insertion_points`).
fn frequent_points_editor(ui: &mut Ui, f: &mut crate::scan_config::FrequentPoints) {
    section(ui, "Handling frequent insertion points");
    ui.label(RichText::new("A point of a ticked type that keeps coming back with the same value, and has raised no issue, gets a lightweight audit; it gets the full audit again when that shows server-side processing.").size(12.0).color(theme::ink_faint()));
    ui.horizontal_wrapped(|ui| {
        ui.checkbox(&mut f.url_params, "URL parameter values");
        ui.checkbox(&mut f.body_params, "Body parameter values");
        ui.checkbox(&mut f.cookies, "Cookie parameter values");
        ui.checkbox(&mut f.param_name, "Parameter name");
        ui.checkbox(&mut f.http_headers, "HTTP headers");
        ui.checkbox(&mut f.entire_body, "Entire body");
        ui.checkbox(&mut f.url_path_filename, "URL path filename");
        ui.checkbox(&mut f.url_path_folders, "URL path folders");
    });
}

/// A count field where 0 turns the limit off.
fn count(ui: &mut Ui, label: &str, v: &mut u64, max: u64) {
    ui.label(label);
    ui.add(egui::DragValue::new(v).range(0..=max));
    ui.end_row();
}

/// A timeout override in seconds; unticked uses the project's.
fn timeout_override(ui: &mut Ui, label: &str, v: &mut Option<u64>) {
    let mut on = v.is_some();
    ui.checkbox(&mut on, label);
    let mut secs = v.unwrap_or(120);
    ui.add_enabled(
        on,
        egui::DragValue::new(&mut secs)
            .range(0..=86_400)
            .suffix(" s"),
    );
    *v = on.then_some(secs);
    ui.end_row();
}

/// Burp's "Handling application errors" for the audit and the crawl
/// (`scanner/crawler.error_handling`), and the task's own timeouts
/// (`*_project_option_overrides`).
fn error_handling_editor(ui: &mut Ui, c: &mut crate::scan_config::ScanConfig, salt: &str) {
    section(ui, "Handling application errors (0 turns a limit off)");
    egui::Grid::new(("error_handling", salt))
        .num_columns(2)
        .spacing([12.0, 2.0])
        .show(ui, |ui| {
            let a = &mut c.audit_errors;
            count(
                ui,
                "Audit: failed checks in a row to skip an insertion point",
                &mut a.skip_point_after,
                1000,
            );
            count(
                ui,
                "Audit: failed insertion points in a row to fail the audit item",
                &mut a.fail_item_after,
                1000,
            );
            count(
                ui,
                "Audit: follow-up passes over failed items",
                &mut a.follow_up_passes,
                10,
            );
            count(
                ui,
                "Audit: pause the task after failed items in a row",
                &mut a.pause_after_items,
                100_000,
            );
            count(
                ui,
                "Audit: pause the task after failed items (%)",
                &mut a.pause_after_percent,
                100,
            );
            let k = &mut c.crawl.errors;
            count(
                ui,
                "Crawl: follow-up passes over timed-out requests",
                &mut k.follow_up_passes,
                10,
            );
            count(
                ui,
                "Crawl: pause the task after timed-out requests in a row",
                &mut k.pause_after_requests,
                100_000,
            );
            count(
                ui,
                "Crawl: pause the task after timed-out requests (%)",
                &mut k.pause_after_percent,
                100,
            );
        });
    ui.add_space(4.0);
    section(ui, "Project option overrides (unticked uses the project's)");
    egui::Grid::new(("option_overrides", salt))
        .num_columns(2)
        .spacing([12.0, 2.0])
        .show(ui, |ui| {
            timeout_override(
                ui,
                "Audit connect timeout",
                &mut c.audit_timeouts.connect_secs,
            );
            timeout_override(
                ui,
                "Audit normal timeout",
                &mut c.audit_timeouts.normal_secs,
            );
            timeout_override(
                ui,
                "Crawl connect timeout",
                &mut c.crawl.timeouts.connect_secs,
            );
            timeout_override(
                ui,
                "Crawl normal timeout",
                &mut c.crawl.timeouts.normal_secs,
            );
        });
    for p in [
        &mut c.audit_errors.pause_after_percent,
        &mut c.crawl.errors.pause_after_percent,
    ] {
        *p = (*p).min(100);
    }
}

/// The issue types of an individual selection, with a filter: every known
/// type when only selected ones are reported, else the ones it lists.
fn individual_issues(
    ui: &mut Ui,
    selected: &mut std::collections::BTreeMap<u32, bool>,
    methods_off: &mut std::collections::BTreeSet<(u32, String)>,
    every_type: bool,
) {
    let id = ui.make_persistent_id("issues_filter");
    let mut filter: String = ui.data(|d| d.get_temp(id)).unwrap_or_default();
    let edit = egui::TextEdit::singleline(&mut filter).hint_text("Filter issue types");
    if ui.add(edit.desired_width(260.0)).changed() {
        ui.data_mut(|d| d.insert_temp(id, filter.clone()));
    }
    let wanted = filter.trim().to_lowercase();
    let name_of = |id: u32| {
        webprobe_core::scan_library::issue_type_name(id)
            .map_or_else(|| format!("0x{id:08x}"), str::to_string)
    };
    let mut ids: std::collections::BTreeSet<u32> = selected.keys().copied().collect();
    if every_type {
        ids.extend(KB_ISSUE_TYPES.iter().map(|(_, id)| *id as u32));
    }
    let mut types: Vec<(String, u32)> = (ids.into_iter())
        .map(|id| (name_of(id), id))
        .filter(|(name, _)| name.to_lowercase().contains(&wanted))
        .collect();
    types.sort();
    let row = ui.spacing().interact_size.y;
    egui::ScrollArea::vertical()
        .id_salt("issues_selected")
        .max_height(180.0)
        .show_rows(ui, row, types.len(), |ui, rows| {
            for (name, id) in &types[rows] {
                let mut on = selected.get(id).copied().unwrap_or(false);
                let missing = webprobe_core::scan::checks_for_issue_type(*id).is_empty();
                let label = if missing {
                    format!("{name} (no WebProbe check: kept, not applied)")
                } else {
                    name.clone()
                };
                ui.horizontal(|ui| {
                    if ui.checkbox(&mut on, label).changed() {
                        selected.insert(*id, on);
                    }
                    if detection_methods(ui, *id, methods_off) {
                        // A file names the methods inside the type's entry.
                        selected.entry(*id).or_insert(on);
                    }
                });
            }
        });
}

/// The ways WebProbe finds issue type `id` that can be left out one by one.
/// True when a switch was changed.
fn detection_methods(
    ui: &mut Ui,
    id: u32,
    off: &mut std::collections::BTreeSet<(u32, String)>,
) -> bool {
    use webprobe_core::scan::{check_method, checks_for_issue_type};
    let methods: std::collections::BTreeSet<&str> = (checks_for_issue_type(id).into_iter())
        .filter_map(check_method)
        .collect();
    if methods.is_empty() {
        return false;
    }
    let mut changed = false;
    let is_off = |off: &std::collections::BTreeSet<(u32, String)>, method: &str| {
        off.contains(&(id, method.to_string()))
    };
    let on = methods.iter().filter(|m| !is_off(off, m)).count();
    ui.push_id(id, |ui| {
        let title = format!("Detection methods: {on} of {}", methods.len());
        ui.menu_button(title, |ui| {
            for method in &methods {
                let mut on = !is_off(off, method);
                if ui.checkbox(&mut on, *method).changed() {
                    let entry = (id, method.to_string());
                    if on {
                        off.remove(&entry);
                    } else {
                        off.insert(entry);
                    }
                    changed = true;
                }
            }
        });
    });
    changed
}

/// Burp's "Issues reported": the scan types, or an individual selection of
/// issue types (shown with each type's switch; the list itself comes from
/// a library configuration).
fn issues_reported_editor(ui: &mut Ui, config: &mut crate::scan_config::ScanConfig) {
    use webprobe_core::scan_library::{
        CAT_INTRUSIVE, CAT_JAVASCRIPT, CAT_LIGHT, CAT_MEDIUM, CAT_PASSIVE, IssueFilter,
    };
    const ALL: u8 = CAT_PASSIVE | CAT_LIGHT | CAT_MEDIUM | CAT_INTRUSIVE | CAT_JAVASCRIPT;
    ui.label(
        RichText::new("Issues reported")
            .strong()
            .size(13.5)
            .color(theme::ink()),
    );
    let mut f = config.issues.clone().unwrap_or(IssueFilter {
        types_on: ALL,
        selected: None,
        only_selected: false,
        methods_off: Default::default(),
    });
    let mut individual = f.selected.is_some();
    if ui
        .checkbox(&mut individual, "Select individual issues")
        .changed()
    {
        f.selected = individual.then(Default::default);
        // A selection made here starts empty and lists every type it runs.
        f.only_selected = individual;
        if !individual {
            f.methods_off.clear();
        }
    }
    if let Some(sel) = &mut f.selected {
        if !f.only_selected {
            ui.label(
                RichText::new(
                    "Types not listed follow the scan types (Burp's \"scan only selected issues\" is off).",
                )
                .size(12.0)
                .color(theme::ink()),
            );
        }
        if f.only_selected && !sel.values().any(|on| *on) {
            ui.label(
                RichText::new(
                    "No issue types selected: an audit with this selection reports nothing.",
                )
                .size(12.0)
                .color(crate::theme::warn()),
            );
        }
        individual_issues(ui, sel, &mut f.methods_off, f.only_selected);
    } else {
        ui.horizontal_wrapped(|ui| {
            for (bit, label) in [
                (CAT_PASSIVE, "Passive"),
                (CAT_LIGHT, "Light active"),
                (CAT_MEDIUM, "Medium active"),
                (CAT_INTRUSIVE, "Intrusive active"),
                (CAT_JAVASCRIPT, "JavaScript analysis"),
            ] {
                let mut on = f.types_on & bit != 0;
                if ui.checkbox(&mut on, label).changed() {
                    f.types_on = if on {
                        f.types_on | bit
                    } else {
                        f.types_on & !bit
                    };
                }
            }
        });
    }
    let new = (f
        != IssueFilter {
            types_on: ALL,
            selected: None,
            only_selected: false,
            methods_off: Default::default(),
        })
    .then_some(f);
    if new != config.issues {
        config.issues = new;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The editor shows the error handling, frequent insertion point and
    /// override sections, so the desktop sets what a configuration file can.
    #[test]
    fn the_editor_shows_error_handling_and_frequent_points() {
        webprobe_active_checks::register();
        webprobe_passive_checks::register();
        let ctx = egui::Context::default();
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(1400.0, 4000.0));
        let mut config = crate::scan_config::ScanConfig::default();
        let mut found: Vec<String> = Vec::new();
        for _ in 0..2 {
            let raw = egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            };
            let out = ctx.run_ui(raw, |ui| {
                egui::CentralPanel::default().show(ui, |ui| {
                    scan_config_editor(ui, &mut config, "t");
                });
            });
            found.clear();
            for cs in &out.shapes {
                if let egui::epaint::Shape::Text(t) = &cs.shape {
                    found.push(t.galley.text().to_string());
                }
            }
            out.drop_without_applying_deltas();
        }
        for want in [
            "Handling frequent insertion points",
            "Cookie parameter values",
            "Handling application errors (0 turns a limit off)",
            "Audit: failed checks in a row to skip an insertion point",
            "Crawl: pause the task after timed-out requests in a row",
            "Audit normal timeout",
            "Consolidate frequently occurring passive issues",
            "Use dynamic JavaScript analysis",
        ] {
            assert!(found.iter().any(|t| t == want), "{want} missing: {found:?}");
        }
        assert_eq!(
            config,
            crate::scan_config::ScanConfig::default(),
            "showing changes nothing"
        );
    }

    /// #1872: an individual selection starts empty and offers every type.
    #[test]
    fn an_individual_selection_lists_every_issue_type() {
        webprobe_active_checks::register();
        webprobe_passive_checks::register();
        let ctx = egui::Context::default();
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(800.0, 600.0));
        let (mut selected, mut off) = Default::default();
        let mut shown = |filter: &str, every_type: bool| {
            let mut found: Vec<String> = Vec::new();
            for _ in 0..2 {
                let raw = egui::RawInput {
                    screen_rect: Some(screen),
                    ..Default::default()
                };
                let out = ctx.run_ui(raw, |ui| {
                    egui::CentralPanel::default().show(ui, |ui| {
                        let id = ui.make_persistent_id("issues_filter");
                        ui.data_mut(|d| d.insert_temp(id, filter.to_string()));
                        individual_issues(ui, &mut selected, &mut off, every_type);
                    });
                });
                found.clear();
                for cs in &out.shapes {
                    if let egui::epaint::Shape::Text(t) = &cs.shape {
                        found.push(t.galley.text().to_string());
                    }
                }
                out.drop_without_applying_deltas();
            }
            found
        };
        let found = shown("sql INJ", true);
        assert!(found.iter().any(|t| t == "SQL injection"), "{found:?}");
        assert!(!found.iter().any(|t| t.contains("ViewState")), "{found:?}");
        // The types WebProbe finds in more than one way say so.
        assert!(
            found.iter().any(|t| t == "Detection methods: 3 of 3"),
            "{found:?}"
        );
        let found = shown("", false);
        assert!(!found.iter().any(|t| t == "SQL injection"), "{found:?}");
        assert!(
            selected.is_empty() && off.is_empty(),
            "showing changes nothing"
        );
    }

    /// A method turned off in the menu is one the checks leave out, and it
    /// goes into a configuration file and back.
    #[test]
    fn a_detection_method_can_be_turned_off() {
        webprobe_active_checks::register();
        webprobe_passive_checks::register();
        let sql = webprobe_core::scan::issue_type_id("SQL injection") as u32;
        let ctx = egui::Context::default();
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(800.0, 600.0));
        let mut off = std::collections::BTreeSet::new();
        let mut changed = false;
        let mut frame = |events: Vec<egui::Event>| {
            let raw = egui::RawInput {
                screen_rect: Some(screen),
                events,
                ..Default::default()
            };
            let out = ctx.run_ui(raw, |ui| {
                egui::CentralPanel::default().show(ui, |ui| {
                    changed |= detection_methods(ui, sql, &mut off);
                });
            });
            let mut texts = Vec::new();
            for cs in &out.shapes {
                if let egui::epaint::Shape::Text(t) = &cs.shape {
                    let at = t.visual_bounding_rect().center();
                    texts.push((t.galley.text().to_string(), at));
                }
            }
            out.drop_without_applying_deltas();
            texts
        };
        for label in ["Detection methods: 3 of 3", "Time delays"] {
            frame(Vec::new());
            let texts = frame(Vec::new());
            let found = texts.iter().find(|(t, _)| t == label);
            let at = found.unwrap_or_else(|| panic!("{label}: {texts:?}")).1;
            frame(vec![egui::Event::PointerMoved(at)]);
            for pressed in [true, false] {
                frame(vec![egui::Event::PointerButton {
                    pos: at,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: Default::default(),
                }]);
            }
            for _ in 0..30 {
                frame(Vec::new());
            }
        }
        assert!(changed);
        assert_eq!(off, [(sql, "Time delays".to_string())].into());
        let config = crate::scan_config::ScanConfig {
            issues: Some(webprobe_core::scan_library::IssueFilter {
                types_on: 0xff,
                selected: Some([(sql, true)].into()),
                only_selected: true,
                methods_off: off,
            }),
            ..Default::default()
        };
        assert!(!config.method_allowed("SQL injection", "Time delays"));
        assert!(config.method_allowed("SQL injection", "Error messages"));
    }
}
