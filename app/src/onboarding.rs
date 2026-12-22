//! First-run setup, verification checklist and sample traffic (M-07).
//!
//! Grounding (Burp build 52685, shipped documentation in
//! `resources/Documentation/burp/documentation/desktop/external-browser-config/`):
//!   * `check-listener.html` — the first step is to check the proxy listener is
//!     running; the default is 127.0.0.1:8080.
//!   * `certificate/index.html` + `proxy-troubleshooting.html` — the CA
//!     certificate is fetched *through the proxy* by visiting `http://burpsuite`;
//!     the browser must already be proxying through Burp. Verification is "visit
//!     an HTTPS URL and get no security warning".
//!   * `check-browser-configuration.html` — "these steps enable you to test
//!     applications that use HTTP; to test HTTPS URLs, install Burp's CA
//!     certificate".
//!   * `certificate/index.html` — most users never do this at all, because the
//!     bundled browser is preconfigured. WebProbe has no bundled browser
//!     (L-05), so the checklist says so instead of pretending otherwise.
//!
//! WebProbe therefore serves its own equivalent page at `http://webprobe` (and
//! answers `http://burpsuite` too, so a tutorial written for Burp still works),
//! with the CA in PEM and DER, exactly where the browser can reach it.

use eframe::egui::{self, RichText, Ui};

use crate::App;
use crate::feedback;
use crate::net;
use crate::theme;

#[cfg(test)]
use webprobe_core::setup_page::{local_response, setup_page};

/// A checklist line, derived from live state rather than from a stored flag, so
/// it cannot claim a step is done when it is not.
pub struct Check {
    pub label: String,
    pub detail: String,
    pub done: bool,
}

/// An exchange the proxy really carried. Seeded test rows (the
/// WEBPROBE_SEED_HISTORY hook) carry a tiny counter as their timestamp and
/// must not tick the onboarding steps.
fn is_real(e: &net::HistEntry) -> bool {
    e.ts >= 1_000_000_000
}

/// Real exchanges in history.
pub fn real_count(history: &[impl std::borrow::Borrow<net::HistEntry>]) -> usize {
    history.iter().filter(|e| is_real((*e).borrow())).count()
}

/// Real exchanges that were intercepted over TLS.
pub fn real_https_count(history: &[impl std::borrow::Borrow<net::HistEntry>]) -> usize {
    let rows = history.iter().map(|e| e.borrow());
    rows.filter(|e| is_real(e) && e.https).count()
}

pub fn checks(app: &App) -> Vec<Check> {
    let port = app
        .shared
        .listen
        .proxy_port
        .load(std::sync::atomic::Ordering::SeqCst);
    let listening = app
        .shared
        .listen
        .running
        .load(std::sync::atomic::Ordering::SeqCst);
    // Counted in place: copying the whole history every frame made the
    // Discover tab slower as the history grew.
    let (https, real) = app
        .shared
        .history
        .with_rows(|rows| (real_https_count(rows), real_count(rows)));
    let waiting = app.shared.count_waiting();

    vec![
        Check {
            label: "Proxy listener is running".into(),
            detail: if listening {
                format!("127.0.0.1:{port}")
            } else {
                format!("not listening on 127.0.0.1:{port}")
            },
            done: listening,
        },
        Check {
            label: "HTTPS interception working".into(),
            // The proxy cannot see whether a browser warned before the user
            // clicked through, so this only claims what it observed.
            detail: if https > 0 {
                format!(
                    "{https} HTTPS exchange{} intercepted and decrypted",
                    if https == 1 { "" } else { "s" }
                )
            } else {
                "visit http://webprobe through the proxy, then trust the CA".into()
            },
            done: https > 0,
        },
        Check {
            label: "Traffic is flowing".into(),
            detail: match real {
                0 => "no requests seen yet".into(),
                1 => "1 request in history".into(),
                n => format!("{n} requests in history"),
            },
            done: real > 0,
        },
        Check {
            label: "Intercept holds messages".into(),
            detail: if app
                .shared
                .intercept
                .on
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                format!("on; {waiting} held")
            } else {
                "off (Ctrl+T toggles)".into()
            },
            done: app
                .shared
                .intercept
                .on
                .load(std::sync::atomic::Ordering::SeqCst),
        },
    ]
}

/// The onboarding panel. Returns true when the user dismissed it this frame.
pub fn panel(app: &mut App, ui: &mut Ui) -> bool {
    let checks = checks(app);
    let done = checks.iter().filter(|c| c.done).count();

    // The button is laid out first, from the right, so a narrow window
    // shortens the labels instead of clipping the button's text.
    // At most as wide as what is on screen, so the button stays visible
    // even when something above widened the page.
    let width = ui
        .available_width()
        .min(ui.clip_rect().right() - ui.cursor().left())
        .max(80.0);
    let hide = ui
        .allocate_ui(egui::vec2(width, 22.0), |ui| {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let hide = ui.small_button("Hide").clicked();
                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    ui.add(
                        egui::Label::new(
                            RichText::new("Set up WebProbe")
                                .size(14.0)
                                .strong()
                                .color(theme::ink()),
                        )
                        .truncate(),
                    );
                    ui.add_space(6.0);
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!("{}/{} steps done", done, checks.len()))
                                .size(12.0)
                                .color(if done == checks.len() {
                                    crate::theme::good()
                                } else {
                                    theme::ink_dim()
                                }),
                        )
                        .truncate(),
                    );
                });
                hide
            })
            .inner
        })
        .inner;

    for check in &checks {
        ui.horizontal(|ui| {
            let (mark, colour) = if check.done {
                (theme::icon::CHECK_CIRCLE, crate::theme::good())
            } else {
                (theme::icon::CIRCLE, theme::ink_faint())
            };
            ui.add_sized(
                [26.0, 18.0],
                egui::Label::new(RichText::new(mark).size(15.0).color(colour)),
            );
            ui.vertical(|ui| {
                ui.label(
                    RichText::new(check.label.clone())
                        .size(12.0)
                        .color(if check.done {
                            theme::ink()
                        } else {
                            theme::ink_dim()
                        }),
                );
                ui.label(
                    RichText::new(check.detail.clone())
                        .size(12.0)
                        .color(theme::ink_faint()),
                );
            });
        });
    }

    ui.add_space(6.0);
    let port = app
        .shared
        .listen
        .proxy_port
        .load(std::sync::atomic::Ordering::SeqCst);
    ui.label(
        RichText::new(format!(
            "Point your browser at 127.0.0.1:{port}, then open http://webprobe to download the CA certificate. Burp's own page is http://burpsuite; both are answered locally by the proxy."
        ))
        .size(12.0)
        .color(theme::ink_dim()),
    );

    ui.add_space(6.0);
    ui.horizontal_wrapped(|ui| {
        if ui.button("Send sample traffic").clicked() {
            sample_traffic(&app.shared);
        }
        if ui.button("Copy CA certificate").clicked() {
            ui.ctx().copy_text(app.shared.mitm.ca_pem().to_string());
            feedback::toast(feedback::Level::Info, "CA certificate copied (PEM)");
        }
        // #1038: the export goes to the folder chosen here or in Proxy
        // settings (one shared value), not always the working directory.
        let dir = crate::proxy_settings::ca_folder_field(ui);
        if ui.button("Export CA certificate").clicked() {
            crate::proxy_settings::export_ca(
                app,
                &dir,
                webprobe_core::ca_export::PEM_NAME,
                app.shared.mitm.ca_pem().as_bytes().to_vec(),
            );
        }
        ui.hyperlink_to(
            "Install the CA (docs)",
            "https://portswigger.net/burp/documentation/desktop/external-browser-config/certificate",
        );
        ui.hyperlink_to("Proxy listener (docs)", "https://portswigger.net/burp/documentation/desktop/external-browser-config");
    });

    hide
}

/// Route one real request through our own listener, so the user can see a
/// history row and a status line. The request goes to a one-shot sample page
/// this process serves on 127.0.0.1, so nothing leaves the machine (#1039:
/// keep the action, but no traffic to a third-party host). Runs off-thread:
/// the listener answers from its own accept loop.
pub fn sample_traffic(shared: &std::sync::Arc<net::Shared>) {
    let shared = shared.clone();
    webprobe_core::util::spawn_contained("onboarding", move || {
        let page = match SamplePage::start() {
            Ok(page) => page,
            Err(e) => {
                feedback::toast(
                    feedback::Level::Error,
                    format!("Sample traffic failed: could not open the local sample page: {e}"),
                );
                return;
            }
        };
        send_sample(&shared, &page.host());
        page.finish();
    });
}

/// The sample page's body: a short HTML page that names itself.
pub const SAMPLE_PAGE: &str = "<!doctype html><title>WebProbe sample page</title><h1>WebProbe sample page</h1><p>This page is served on 127.0.0.1 by WebProbe itself, for the Discover tab's \"Send sample traffic\" button. It went through the proxy listener, so it is now in Proxy history.</p>";

/// A one-request HTTP server on 127.0.0.1 that answers [`SAMPLE_PAGE`].
struct SamplePage {
    addr: std::net::SocketAddr,
    served: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl SamplePage {
    fn start() -> std::io::Result<Self> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let served = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = served.clone();
        webprobe_core::util::spawn_contained("onboarding sample page", move || {
            use std::io::{Read, Write};
            let Ok((mut s, _)) = listener.accept() else {
                return;
            };
            flag.store(true, std::sync::atomic::Ordering::SeqCst);
            let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(5)));
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{SAMPLE_PAGE}",
                SAMPLE_PAGE.len()
            );
        });
        Ok(SamplePage { addr, served })
    }

    /// "127.0.0.1:port", for the request line and Host header.
    fn host(&self) -> String {
        format!("127.0.0.1:{}", self.addr.port())
    }

    /// If the proxy never reached the page (the listener is off), connect
    /// once so its thread's accept returns and the thread ends.
    fn finish(self) {
        if !self.served.load(std::sync::atomic::Ordering::SeqCst) {
            let _ =
                std::net::TcpStream::connect_timeout(&self.addr, std::time::Duration::from_secs(1));
        }
    }
}

/// The sample request, sent through the listener to `host` (tests use a local
/// upstream so they never depend on, or send traffic to, the internet).
#[cfg(test)]
pub fn sample_traffic_to(shared: &std::sync::Arc<net::Shared>, host: &str) {
    let shared = shared.clone();
    let host = host.to_string();
    webprobe_core::util::spawn_contained("onboarding", move || send_sample(&shared, &host));
}

/// One sample request through the listener to `host`, reported in the
/// event log and a toast. Blocks until the proxy answers.
/// Whether the proxy would take the sample to the loopback page itself: no
/// listener redirect to another host and no upstream proxy for 127.0.0.1.
/// Either would carry the sample off this machine (#1039 review), so the
/// button then sends nothing and says why.
fn sample_route_is_local(shared: &net::Shared, listener_port: u16) -> Result<(), String> {
    let loopback = |h: &str| matches!(h, "127.0.0.1" | "localhost" | "::1" | "[::1]");
    if let Some((host, port)) = shared.listen.redirects.lock().get(&listener_port).cloned()
        && !loopback(&host)
    {
        return Err(format!(
            "the listener on port {listener_port} redirects to {host}:{port}"
        ));
    }
    let up = shared.upstream_for("127.0.0.1");
    if up.kind != crate::upstream::UpstreamKind::None {
        return Err(format!(
            "an upstream proxy ({}:{}) is set for 127.0.0.1",
            up.host, up.port
        ));
    }
    Ok(())
}

fn send_sample(shared: &std::sync::Arc<net::Shared>, host: &str) {
    let port = shared
        .listen
        .proxy_port
        .load(std::sync::atomic::Ordering::SeqCst);
    if let Err(why) = sample_route_is_local(shared, port) {
        shared.log(&format!("Sample traffic not sent: {why}"));
        feedback::toast(
            feedback::Level::Error,
            format!("Sample traffic not sent: {why}, so it would leave this machine"),
        );
        return;
    }
    let request = format!(
        "GET http://{host}/ HTTP/1.1\r\nHost: {host}\r\nUser-Agent: WebProbe/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    {
        let out = crate::send_internal_probe(port, request.as_bytes());
        if out.is_empty() {
            shared.log(&format!(
                "Sample traffic failed: no response from the proxy on 127.0.0.1:{port}"
            ));
            feedback::toast(
                feedback::Level::Error,
                format!("No response from 127.0.0.1:{port}; start the listener first"),
            );
            return;
        }
        let status = String::from_utf8_lossy(&out)
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        shared.log(&format!("Sample traffic: {status}"));
        feedback::toast(
            feedback::Level::Success,
            format!("Sample traffic: {status}"),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeded_rows_do_not_count_as_traffic() {
        let row = |ts: u64, https: bool| net::HistEntry {
            ts,
            https,
            ..Default::default()
        };
        // The seed hook stamps rows 0, 1, 2, ...; real rows carry unix time.
        let history = vec![
            row(0, true),
            row(7, true),
            row(29, false),
            row(1_794_000_000, false),
            row(1_794_000_001, true),
        ];
        assert_eq!(super::real_count(&history), 2);
        assert_eq!(super::real_https_count(&history), 1);
        assert_eq!(super::real_https_count(&history[..3]), 0);
    }

    #[test]
    fn setup_hosts_are_answered_locally() {
        for host in ["webprobe", "burpsuite", "WEBPROBE", "burpsuite:8080"] {
            let r = local_response(host, "/", 8080, "PEM", b"DER").expect(host);
            let text = String::from_utf8_lossy(&r);
            assert!(text.starts_with("HTTP/1.1 200 OK"), "{host}");
            assert!(text.contains("WebProbe proxy"), "{host}");
        }
        assert!(local_response("example.com", "/", 8080, "PEM", b"DER").is_none());
    }

    #[test]
    fn ca_downloads_have_the_right_content_type() {
        let pem = local_response("webprobe", "/webprobe-ca.pem", 8080, "PEM", b"DER").unwrap();
        let text = String::from_utf8_lossy(&pem);
        assert!(text.contains("application/x-pem-file"), "{text}");
        assert!(pem.ends_with(b"PEM"));

        let der = local_response("webprobe", "/webprobe-ca.der", 8080, "PEM", b"DER").unwrap();
        let text = String::from_utf8_lossy(&der);
        assert!(text.contains("application/pkix-cert"), "{text}");
        assert!(der.ends_with(b"DER"));
    }

    #[test]
    fn page_documents_both_paths_and_the_verification_step() {
        let page = setup_page(8080);
        assert!(page.contains("127.0.0.1:8080"));
        assert!(page.contains("/webprobe-ca.pem") && page.contains("/webprobe-ca.der"));
        assert!(page.contains("Ctrl+K"));
        // Burp serves the same page at http://burpsuite, and the port shown must
        // be the listener's, not a hard-coded 8080.
        assert!(setup_page(9090).contains("127.0.0.1:9090"));
    }
    /// #1039: the button's own sample goes to the loopback sample page, not
    /// to a host on the internet, and still lands in Proxy history.
    #[test]
    fn sample_traffic_stays_on_this_machine() {
        use std::sync::atomic::Ordering;

        let shared = net::Shared::in_memory();
        // Port 0: the listener binds a free port itself and stores it, so
        // no other process can take the port between a probe and the bind.
        shared.listen.proxy_port.store(0, Ordering::SeqCst);
        net::start_proxy(shared.clone());
        for _ in 0..100 {
            if shared.listen.running.load(Ordering::SeqCst) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(
            shared.listen.running.load(Ordering::SeqCst),
            "listener never started"
        );
        sample_traffic(&shared);
        for _ in 0..100 {
            if !shared.history.is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let history = shared.history.snapshot();
        assert_eq!(history.len(), 1, "one sample row");
        assert_eq!(history[0].host, "127.0.0.1", "the sample stays on loopback");
        assert_eq!(history[0].status, "200");
    }

    /// #1039 review: a listener redirect or an upstream proxy for 127.0.0.1
    /// would carry the sample off the machine, so it is not sent then.
    #[test]
    fn sample_is_not_sent_when_the_route_leaves_the_machine() {
        let shared = net::Shared::in_memory();
        assert!(sample_route_is_local(&shared, 8080).is_ok());
        shared
            .listen
            .redirects
            .lock()
            .insert(8080, ("example.test".into(), 80));
        assert!(
            sample_route_is_local(&shared, 8080)
                .unwrap_err()
                .contains("example.test")
        );
        assert!(
            sample_route_is_local(&shared, 8081).is_ok(),
            "another listener is not redirected"
        );
        shared.listen.redirects.lock().clear();
        *shared.egress.upstream.lock() = crate::upstream::UpstreamConfig {
            kind: crate::upstream::UpstreamKind::Http,
            host: "proxy.test".into(),
            port: "3128".into(),
            ..Default::default()
        };
        assert!(
            sample_route_is_local(&shared, 8080)
                .unwrap_err()
                .contains("proxy.test")
        );
    }

    /// With the listener off, the sample page's thread still ends.
    #[test]
    fn the_sample_page_ends_when_nothing_reaches_it() {
        let page = SamplePage::start().unwrap();
        let addr = page.addr;
        page.finish();
        // The one accept was used up by finish(): the thread ends and drops
        // the listener. Wait for that rather than for a fixed time.
        let closed = (0..100).any(|_| {
            let refused =
                std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(200))
                    .is_err();
            if !refused {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            refused
        });
        assert!(closed, "the sample page still listens");
    }

    #[test]
    fn sample_traffic_populates_history_through_the_listener() {
        use std::sync::atomic::Ordering;

        let shared = net::Shared::in_memory(); // already an Arc<Shared>
        // Port 0: the listener binds a free port itself and stores it, so
        // no other process can take the port between a probe and the bind.
        shared.listen.proxy_port.store(0, Ordering::SeqCst);
        net::start_proxy(shared.clone());
        for _ in 0..100 {
            if shared.listen.running.load(Ordering::SeqCst) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(
            shared.listen.running.load(Ordering::SeqCst),
            "listener never started"
        );

        // A local upstream: the test must not depend on the internet.
        let upstream = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let up_port = upstream.local_addr().unwrap().port();
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            if let Ok((mut s, _)) = upstream.accept() {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            }
        });
        sample_traffic_to(&shared, &format!("127.0.0.1:{up_port}"));
        for _ in 0..100 {
            if !shared.history.is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let history = shared.history.snapshot();
        assert!(
            !history.is_empty(),
            "sample traffic never reached the proxy"
        );
        assert_eq!(history[0].host, "127.0.0.1");
        assert_eq!(history[0].status, "200");
    }
}
