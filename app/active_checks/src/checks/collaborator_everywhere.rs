use super::*;

// ---------------------------------------------------------------- Collaborator everywhere

/// One request of burp.Zc7h's set (burp.Zs61.Zu built by Zcg4): which ids it
/// carries and how Burp names where each went (burp.Zez7.ZP labels).
pub struct EverywhereProbe {
    pub request: String,
    /// The TLS server name to send instead of the host's (the SNI probe).
    pub sni: Option<String>,
    /// (slot, payload as shown, where it went).
    pub ids: Vec<(&'static str, String, &'static str)>,
}

/// The slots of burp.Zc7h, in Zs61.Zu order. The request-line variants
/// (auth fragment, absolute URL, CONNECT) are only built when no upstream
/// proxy serves the host; the SNI variant only for an HTTPS target.
pub const EVERYWHERE_SLOTS: [&str; 13] = [
    "host", "xfh", "hostauth", "authfrag", "absurl", "sni", "xff", "tci", "xrip", "referer", "wap",
    "scraped", "connect",
];

/// burp.Zcg4's requests for the target `host_hdr` (`host`:`port`), each
/// with the Collaborator name of its slot (`collab(slot)`), and burp.Zcg4.ZP's
/// default headers. `direct`: no upstream proxy (request-line variants);
/// `https`: the target speaks TLS (the SNI variant).
pub fn everywhere_probes(
    host_hdr: &str,
    host: &str,
    port: u16,
    direct: bool,
    https: bool,
    collab: &dyn Fn(&str) -> Option<String>,
) -> Vec<EverywhereProbe> {
    const DEFAULTS: &str =
        "Pragma: no-cache\r\nCache-Control: no-cache, no-transform\r\nConnection: close\r\n";
    let mut out = Vec::new();
    let one = |out: &mut Vec<EverywhereProbe>,
               slot: &'static str,
               label: &'static str,
               build: &dyn Fn(&str) -> (String, String)| {
        if let Some(c) = collab(slot) {
            let (request, shown) = build(&c);
            out.push(EverywhereProbe {
                request,
                sni: None,
                ids: vec![(slot, shown, label)],
            });
        }
    };
    one(&mut out, "host", "HTTP Host header", &|c| {
        (
            format!("GET / HTTP/1.1\r\nHost: {c}\r\n{DEFAULTS}\r\n"),
            c.to_string(),
        )
    });
    one(&mut out, "xfh", "HTTP X-Forwarded-Host header", &|c| {
        (
            format!(
                "GET / HTTP/1.1\r\nHost: {host_hdr}\r\nX-Forwarded-Host: {c}\r\n{DEFAULTS}\r\n"
            ),
            c.to_string(),
        )
    });
    one(&mut out, "hostauth", "HTTP Host header", &|c| {
        (
            format!("GET / HTTP/1.1\r\nHost: {host}:{port}@{c}\r\n{DEFAULTS}\r\n"),
            c.to_string(),
        )
    });
    if direct {
        one(&mut out, "authfrag", "HTTP Request-Line", &|c| {
            (
                format!("GET @{c}/ HTTP/1.1\r\nHost: {host_hdr}\r\n{DEFAULTS}\r\n"),
                format!("@{c}/"),
            )
        });
        one(&mut out, "absurl", "HTTP Request-Line", &|c| {
            (
                format!("GET http://{c}/ HTTP/1.1\r\nHost: {host_hdr}\r\n{DEFAULTS}\r\n"),
                format!("http://{c}/"),
            )
        });
    }
    // Zs61.Zu:47-49, only for a TLS target (Zp42.ZLX): the Host-header
    // request (Zsbf maps SSL_SNI to Zcg4.ZV case 2, which shares case 1)
    // sent with the same Collaborator name as the TLS server name
    // (Ze2j.issueRequest: Zs31.ZG(payload), the payload being the bare
    // domain, Zs61.Zz default case).
    if https && let Some(c) = collab("sni") {
        out.push(EverywhereProbe {
            request: format!("GET / HTTP/1.1\r\nHost: {c}\r\n{DEFAULTS}\r\n"),
            sni: Some(c.clone()),
            ids: vec![("sni", c, "SSL SNI value and the HTTP Host header")],
        });
    }
    // Zs61.ZH(NONE) -> Zcg4.ZZ: one request, six headers, an id each.
    type HeaderProbe = (
        &'static str,
        &'static str,
        &'static str,
        &'static dyn Fn(&str) -> String,
    );
    let headers: [HeaderProbe; 6] = [
        (
            "xff",
            "X-Forwarded-For",
            "HTTP X-Forwarded-For header",
            &|c| c.to_string(),
        ),
        (
            "tci",
            "True-Client-IP",
            "HTTP True-Client-IP header",
            &|c| c.to_string(),
        ),
        ("xrip", "X-Real-IP", "HTTP X-Real-IP header", &|c| {
            c.to_string()
        }),
        ("referer", "Referer", "HTTP Referer header", &|c| {
            format!("http://{c}/")
        }),
        ("wap", "X-WAP-Profile", "HTTP X-WAP-Profile header", &|c| {
            format!("http://{c}/wap.xml")
        }),
        ("scraped", "X-Scraped", "HTTP X-Scraped header", &|c| {
            c.to_string()
        }),
    ];
    let mut lines = String::new();
    let mut ids = Vec::new();
    for (slot, name, label, value) in headers {
        if let Some(c) = collab(slot) {
            lines.push_str(&format!("{name}: {}\r\n", value(&c)));
            ids.push((slot, c, label));
        }
    }
    if !ids.is_empty() {
        out.push(EverywhereProbe {
            request: format!("GET / HTTP/1.1\r\nHost: {host_hdr}\r\n{lines}{DEFAULTS}\r\n"),
            sni: None,
            ids,
        });
    }
    if direct {
        one(
            &mut out,
            "connect",
            "HTTP Request-Line of a CONNECT request",
            &|c| {
                (
                    format!("CONNECT {c}:443 HTTP/1.1\r\nHost: {host_hdr}\r\n{DEFAULTS}\r\n"),
                    format!("{c}:443"),
                )
            },
        );
    }
    out
}

/// burp.Zc7h (APH_CollaboratorEverywhere), once per host: Collaborator
/// names in the Host header, X-Forwarded-Host, the request line and the
/// client-IP / Referer headers (burp.Zs61, Zcg4). Each id raises External
/// service interaction when the Collaborator sees it; a response that
/// already holds the Collaborator's content raises Out-of-band resource
/// load (HTTP) at once (burp.Zsrh.ZT).
pub struct CollaboratorEverywhere;

impl RequestCheck for CollaboratorEverywhere {
    fn id(&self) -> &'static str {
        "active.collaborator-everywhere"
    }
    fn issue(&self) -> &'static str {
        "External service interaction (DNS)"
    }
    fn scope(&self) -> Scope {
        Scope::Host
    }
    fn run(&self, cx: &ScanCtx) {
        if cx.stopped() || !cx.oob.iter().any(|(k, _, _)| k.starts_with("#host:ce:")) {
            return;
        }
        let (scheme, _) = origin_of(cx);
        if !cx
            .state()
            .everywhere_hosts
            .lock()
            .insert(format!("{scheme}://{}:{}", cx.host, cx.port))
        {
            return;
        }
        let direct = cx.shared.upstream_for(&cx.host).kind
            == webprobe_upstream::upstream::UpstreamKind::None;
        let find = |slot: &str| {
            cx.oob
                .iter()
                .find(|(k, _, _)| *k == format!("#host:ce:{slot}"))
                .cloned()
        };
        let collab = |slot: &str| find(slot).map(|(_, _, d)| d);
        for probe in everywhere_probes(
            &cx.host_hdr,
            &cx.host,
            cx.port,
            direct,
            cx.entry.https,
            &collab,
        ) {
            if cx.stopped() {
                break;
            }
            let mut ctx = net::SendContext::capture();
            ctx.sni = probe.sni.clone();
            let resp = cx.exchange_with(probe.request.as_bytes(), &ctx).resp;
            for (slot, shown, label) in &probe.ids {
                let Some((_, token, domain)) = find(slot) else {
                    continue;
                };
                let mut issue = mk(
                    "medium",
                    &format!("Out-of-band payload embedded via the {label}"),
                    &cx.entry,
                    String::new(),
                )
                .with_evidence(vec![ScanEvidence::new(
                    probe.request.as_bytes(),
                    resp.as_deref(),
                )]);
                issue.path = "/".into();
                let delivery =
                    webprobe_collab::oob::delivery_sentence("The payload", shown, label, ".");
                cx.shared
                    .oob
                    .register_delivered(token.clone(), None, issue, delivery);
                if let Some(r) = resp.as_deref()
                    && fetched_in_band(r, &token, |host| {
                        let control = probe.request.replace(domain.as_str(), host);
                        cx.exchange_with(control.as_bytes(), &ctx).resp
                    })
                {
                    let mut i = oob_resource_load_issue(
                        &cx.entry,
                        &webprobe_collab::oob::delivery_sentence("The payload", shown, label, ""),
                        &probe.request,
                        r,
                    );
                    i.path = "/".into();
                    cx.report(vec![i]);
                }
            }
        }
    }
}

/// burp.Ze2n.Zt: the response holds the value the Collaborator served for
/// `token` (searched ignoring case, net.portswigger.Zkk.ZT(…, true)).
pub fn inband_hit(resp: &[u8], token: &str) -> bool {
    let marker = webprobe_collab::collaborator::inband_marker(token).to_ascii_lowercase();
    !marker.is_empty()
        && resp
            .to_ascii_lowercase()
            .windows(marker.len())
            .any(|w| w == marker.as_bytes())
}

/// Whether `resp` holds what the Collaborator serves for `token` because the
/// application fetched it. That content is the token reversed, which a page
/// that turns its input round shows as well (#2183): `with_host` sends the
/// same probe for a host that does not exist, and an answer that has that
/// name reversed proves nothing was fetched.
pub fn fetched_in_band(
    resp: &[u8],
    token: &str,
    with_host: impl FnOnce(&str) -> Option<Vec<u8>>,
) -> bool {
    if !inband_hit(resp, token) {
        return false;
    }
    let word = webprobe_support::util::rnd_id(20);
    let control = with_host(&format!("{word}.invalid"));
    !control.is_some_and(|r| inband_hit(&r, &word))
}

/// "Out-of-band resource load (HTTP)" found in-band, in burp.Zwu1's words:
/// the fixed lead, the delivery sentence (burp.Zez7.Ze), then what the
/// application did with the URL. High and certain: the content came back.
pub fn oob_resource_load_issue(
    entry: &HistEntry,
    delivery: &str,
    req: &str,
    resp: &[u8],
) -> ScanIssue {
    let mut i = mk(
        "high",
        "Out-of-band resource load (HTTP)",
        entry,
        format!(
            "It is possible to induce the application to retrieve the contents of an arbitrary external URL and return those contents in its own response.{delivery}.<br><br>The application performed an HTTP request to the specified domain. The response from that request was then included in the application's own response."
        ),
    );
    i.confidence = "Certain".into();
    i.with_evidence(vec![ScanEvidence::new(req.as_bytes(), Some(resp))])
}

/// burp.Zx8l / Zibp: a value Burp leaves alone because it reads as a
/// boolean ("true" / "false", compared ignoring case).
pub fn is_bool_word(v: &str) -> bool {
    v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("false")
}

/// burp.Zibp.ZU's value test: not a boolean word and no \u0002 byte.
pub fn zibp_zu_value_ok(v: &str) -> bool {
    !is_bool_word(v) && !v.contains('\u{2}')
}

/// The insertion-point phase: every applicable check in registry order on
/// every point. Up to `scan_cfg.concurrency` points are audited at once
/// (AR-05); with 1 they go strictly in order. A point's own checks always
/// run one after another. No new point is started once the scan is stopped.
/// Run the point checks over `points`. True when the audit item failed
/// (`scanner.error_handling`): enough insertion points in a row were cut
/// short by requests that got no response that the rest were skipped.
pub fn run_point_checks(cx: &ScanCtx, points: &[InsertionPoint]) -> bool {
    run_point_checks_counted(cx, points, &|| {})
}

/// [`run_point_checks`], calling `on_scanned` after each insertion point
/// whose audit ran to its end (the Dashboard's Scanned insertion points).
pub fn run_point_checks_counted(
    cx: &ScanCtx,
    points: &[InsertionPoint],
    on_scanned: &(dyn Fn() + Sync),
) -> bool {
    let config = crate::scan_config::run_config(&cx.shared).lock().clone();
    let errors = config.audit_errors;
    // Failed insertion points in a row, and whether the item has failed.
    let failed_points = std::sync::atomic::AtomicU64::new(0);
    let item_failed = std::sync::atomic::AtomicBool::new(false);
    // Scan-wide state. A point starts from what the points finished before
    // it left here and adds its own when it is done.
    let state = webprobe_support::sync::Mutex::new(ScanState::default());
    let next = std::sync::atomic::AtomicUsize::new(0);
    let audit_points = || {
        loop {
            let idx = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let Some(ip) = points.get(idx) else { break };
            if cx.stopped() || item_failed.load(std::sync::atomic::Ordering::SeqCst) {
                break;
            }
            let (mut st, seen) = {
                let all = state.lock();
                (all.clone(), (all.stored_markers.len(), all.oob_used.len()))
            };
            let mut pt = PointRun {
                idx,
                ip,
                sqli_reported: false,
                cmd_reported: false,
                xpath_reported: false,
                in_script_or_attribute: false,
            };
            // Failed checks in a row on this point. A check failed when
            // more than half of its own requests got no response.
            let mut failed_checks = 0u64;
            let mut point_failed = false;
            // scanner.frequently_occurring_insertion_points: a frequent
            // point whose lightweight audit shows no processing is done.
            let checks: Vec<_> = (POINT_CHECKS.iter())
                .filter(|c| check_applies(**c, ip, &config) && cx.runs_check(c.id(), c.issue()))
                .collect();
            let frequent = (!checks.is_empty() && config.frequent_points.covers(ip))
                .then(|| FrequentPoint::of(cx, idx, ip, checks.len()));
            let quick_only = (frequent.as_ref())
                .is_some_and(|point| point.is_frequent(cx) && !point.is_processed(cx, idx, ip));
            if quick_only {
                cx.shared.event(
                    webprobe_support::diagnostics::Level::Info,
                    "scan.frequent_point",
                    "Scanner: lightweight audit of a frequently occurring insertion point",
                    &[webprobe_support::diagnostics::Field::Count(
                        "insertion_point",
                        idx as u64,
                    )],
                );
            }
            let issues_before = cx.shared.issues.lock().len();
            let point_cx = ScanCtx {
                point: ip.describe_short(false),
                ..cx.clone()
            };
            for check in checks.into_iter().filter(|_| !quick_only) {
                let before = crate::net::scanner_sends();
                let started = std::time::Instant::now();
                check.run(&point_cx, &mut st, &mut pt);
                let after = crate::net::scanner_sends();
                let (sent, bad) = (after.0 - before.0, after.1 - before.1);
                crate::net::check_stats::record(&cx.shared, check.id(), sent, started.elapsed());
                if sent > 0 {
                    if bad * 2 > sent {
                        failed_checks += 1;
                    } else {
                        failed_checks = 0;
                    }
                }
                if errors.skip_point_after > 0 && failed_checks >= errors.skip_point_after {
                    point_failed = true;
                    break;
                }
            }
            if point_failed {
                cx.shared.event(
                    webprobe_support::diagnostics::Level::Warn,
                    "scan.point_skipped",
                    "Scanner: skipped the rest of an insertion point after failed audit checks",
                    &[
                        webprobe_support::diagnostics::Field::Count("insertion_point", idx as u64),
                        webprobe_support::diagnostics::Field::Count("failed_checks", failed_checks),
                    ],
                );
                let n = failed_points.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                if errors.fail_item_after > 0 && n >= errors.fail_item_after {
                    item_failed.store(true, std::sync::atomic::Ordering::SeqCst);
                }
            } else {
                failed_points.store(0, std::sync::atomic::Ordering::SeqCst);
            }
            if let Some(point) = frequent.filter(|_| !quick_only && !point_failed) {
                let raised = raised_at_point(
                    &cx.shared.issues.lock(),
                    issues_before,
                    &cx.entry.host,
                    &cx.entry.path,
                    &ip.describe_short(false),
                );
                point.audited(cx, raised);
            }
            if !point_failed && !cx.stopped() {
                on_scanned();
            }
            let mut all = state.lock();
            all.stored_markers.extend(st.stored_markers.drain(seen.0..));
            all.oob_used.extend(st.oob_used.drain(seen.1..));
        }
    };
    let workers = crate::resource_pool::run_concurrency(&cx.shared).min(points.len());
    if workers <= 1 {
        audit_points();
        return item_failed.load(std::sync::atomic::Ordering::SeqCst);
    }
    // The workers send as this thread does (tool, HTTP/2 choice, SNI).
    let context = crate::net::SendContext::capture();
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                let _worker = webprobe_support::util::enter_worker("scan-point");
                let _context = context.install();
                audit_points();
            });
        }
    });
    item_failed.load(std::sync::atomic::Ordering::SeqCst)
}

/// Montoya extensions' active scan checks (R-03 stage 4), after the
/// built-in ones: each extension gets the base request, its response and
/// the scan's insertion points; the requests its checks make go through
/// `cx.send`, so stop, pause, progress and stored-input detection apply,
/// and a stopped scan refuses them.
pub fn run_extension_checks(cx: &ScanCtx, points: &[InsertionPoint]) {
    audit_passive_on_base(cx);
    let exts = crate::ext_host::active_hooks(&cx.shared);
    let exts: Vec<_> = exts
        .into_iter()
        .filter(|e| e.ui().is_some_and(|u| u.active_checks > 0))
        .collect();
    if exts.is_empty() || cx.stopped() {
        return;
    }
    struct Helper<'a> {
        cx: &'a ScanCtx,
        points: Vec<&'a InsertionPoint>,
    }
    impl crate::ext_host::ScanHelper for Helper<'_> {
        fn send(&self, req: &[u8]) -> Option<Vec<u8>> {
            let r = self.cx.send(req);
            bump_progress(&self.cx.shared);
            r
        }
        fn build(&self, point: usize, payload: &[u8]) -> Option<Vec<u8>> {
            let ip = self.points.get(point)?;
            let built = crate::scan::insertion::inject_payload_bytes(&self.cx.req, ip, payload);
            (!built.is_empty()).then_some(built)
        }
        fn stopped(&self) -> bool {
            self.cx.stopped()
        }
    }
    let mut msg = crate::ext_host::ScanMessage {
        request: cx.req.clone().into_bytes(),
        response: cx.baseline.resp.clone(),
        service: crate::ext_host::HttpService::new(&cx.entry.host, cx.entry.port, cx.entry.https),
        points: Vec::new(),
    };
    for e in exts {
        if cx.stopped() {
            break;
        }
        // An extension adds the points it provides itself.
        let points: Vec<_> = (points.iter())
            .filter(|p| !matches!(&p.kind, IpKind::Extension(own) if own.0.is_from(&e)))
            .collect();
        msg.points = (points.iter())
            .map(|p| {
                crate::ext_host::ScanPoint::new(
                    p.name.clone(),
                    p.decoded_value(),
                    p.kind.point_type().montoya_type(),
                )
            })
            .collect();
        let helper = Helper { cx, points };
        let issues = e.scan_active(&msg, &helper);
        if !issues.is_empty() {
            crate::scan::add_issues(&cx.shared, issues);
        }
    }
}

/// An extension's active audit also runs the passive checks once, on the
/// base request and the response it got, as Burp's does (golden
/// montoya-scanner: the passive checks and a legacy passive check see
/// `GET /scan?a=1&b=two resp=200` during `LEGACY_ACTIVE_AUDIT_CHECKS`).
fn audit_passive_on_base(cx: &ScanCtx) {
    let id = cx.shared.scan.current_task();
    let is_ext_active = id != 0
        && crate::audit_plan::plan_of(&cx.shared, id)
            .is_some_and(|p| p.mode == crate::audit_plan::Mode::Active);
    let Some(resp) = cx.baseline.resp.as_ref().filter(|_| is_ext_active) else {
        return;
    };
    let Some(hooks) = crate::net::scan_hooks() else {
        return;
    };
    let mut entry = cx.entry.clone();
    entry.req_raw = cx.req.clone().into_bytes().into();
    entry.resp_raw = Some(resp.clone().into());
    let issues = hooks.passive_check_live(&cx.shared, &entry);
    crate::scan::add_passive_issues_owned(&cx.shared, issues, Some(id));
}

/// Runs `audit` (the audit's phases) while the checks that run beside it
/// ([`RequestCheck::beside`]) run on their own thread, with the caller's
/// send context; returns once both are done.
/// Batch audits whose beside checks may outlive the item that started
/// them, keyed by the `Shared`'s address, with the threads still running.
static DEFERRED: webprobe_support::sync::Mutex<Vec<(usize, Vec<std::thread::JoinHandle<()>>)>> =
    webprobe_support::sync::Mutex::new(Vec::new());

fn shared_key(shared: &Arc<Shared>) -> usize {
    Arc::as_ptr(shared) as usize
}

/// While held, the checks that run beside an item's audit (the client-side
/// desync pause, about a minute, once per host) are left running when the
/// item's own audit is done, so the batch goes on to its next item instead
/// of waiting the pause out: Burp's other items go on during that pause too.
/// Dropping it waits for every such check, so the batch still ends after
/// them and their issues are in before it reports.
pub struct BesideDeferral(usize);

pub fn defer_beside_checks(shared: &Arc<Shared>) -> BesideDeferral {
    let key = shared_key(shared);
    let mut d = DEFERRED.lock();
    if !d.iter().any(|(k, _)| *k == key) {
        d.push((key, Vec::new()));
    }
    BesideDeferral(key)
}

impl Drop for BesideDeferral {
    fn drop(&mut self) {
        let handles = {
            let mut d = DEFERRED.lock();
            let Some(i) = d.iter().position(|(k, _)| *k == self.0) else {
                return;
            };
            d.swap_remove(i).1
        };
        for h in handles {
            let _ = h.join();
        }
    }
}

pub fn with_beside_checks<R>(cx: &ScanCtx, audit: impl FnOnce() -> R) -> R {
    let config = crate::scan_config::run_config(&cx.shared).lock().clone();
    let beside: Vec<&dyn RequestCheck> = REQUEST_CHECKS
        .iter()
        .copied()
        .filter(|c| c.beside() && config.check_enabled(c.id()) && cx.runs_check(c.id(), c.issue()))
        .collect();
    if beside.is_empty() {
        return audit();
    }
    let context = crate::net::SendContext::capture();
    let key = shared_key(&cx.shared);
    {
        let mut d = DEFERRED.lock();
        if let Some((_, handles)) = d.iter_mut().find(|(k, _)| *k == key) {
            let owned = cx.clone();
            let ids: Vec<&'static str> = beside.iter().map(|c| c.id()).collect();
            handles.retain(|h| !h.is_finished());
            handles.push(webprobe_support::util::spawn_contained(
                "scan-beside",
                move || {
                    let _worker = webprobe_support::util::enter_worker("scan-beside");
                    let _context = context.install();
                    for check in REQUEST_CHECKS.iter().filter(|c| ids.contains(&c.id())) {
                        if owned.stopped() {
                            break;
                        }
                        crate::net::check_stats::counted(&owned.shared, check.id(), || {
                            check.run(&owned)
                        });
                    }
                },
            ));
            drop(d);
            return audit();
        }
    }
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let _worker = webprobe_support::util::enter_worker("scan-beside");
            let _context = context.install();
            for check in beside {
                if cx.stopped() {
                    break;
                }
                crate::net::check_stats::counted(&cx.shared, check.id(), || check.run(cx));
            }
        });
        audit()
    })
}

/// The request phase: every request-level check once, honouring groups.
/// Checks that run beside the audit are left to [`with_beside_checks`].
///
/// The checks are independent of one another except within a group (the
/// DOM checks share one render), so each group runs as one unit, in
/// order, and the units are shared out among up to `scan_cfg.concurrency`
/// workers. The scan permit pool still caps the requests in flight, so this
/// keeps the pool busy without loading the target harder than configured.
pub fn run_request_checks(cx: &ScanCtx) {
    let config = crate::scan_config::run_config(&cx.shared).lock().clone();
    let mut units: Vec<(Option<&'static str>, Vec<&'static dyn RequestCheck>)> = Vec::new();
    for check in REQUEST_CHECKS.iter().copied() {
        if check.beside()
            || !config.check_enabled(check.id())
            || !cx.runs_check(check.id(), check.issue())
        {
            continue;
        }
        match check.group() {
            Some(g) => match units.iter_mut().find(|(name, _)| *name == Some(g)) {
                Some((_, list)) => list.push(check),
                None => units.push((Some(g), vec![check])),
            },
            None => units.push((None, vec![check])),
        }
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let work = || {
        loop {
            let idx = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let Some((group, list)) = units.get(idx) else {
                break;
            };
            // A group runs only if the scan was live when it started,
            // except the checks that read a DOM already rendered.
            let gate = group.is_none() || !cx.stopped();
            for check in list {
                if group.is_some() && !gate && !check.consumes_cached_dom_after_stop() {
                    continue;
                }
                crate::net::check_stats::counted(&cx.shared, check.id(), || check.run(cx));
            }
        }
    };
    let workers = cx
        .shared
        .scan_cfg
        .concurrency()
        .clamp(1, 16)
        .min(units.len());
    if workers <= 1 {
        work();
        return;
    }
    let context = crate::net::SendContext::capture();
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                let _worker = webprobe_support::util::enter_worker("scan-request");
                let _context = context.install();
                work();
            });
        }
    });
}
