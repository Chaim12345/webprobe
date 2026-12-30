//! Repeater's settings for one tab. A tab follows Repeater's own settings
//! until one of them is changed in the tab's menu; from then on it has its own.

use crate::App;
use crate::project::ProjectRepeaterOptions;
use eframe::egui::{self, RichText, Ui};
use webprobe_core::burp_config::{RepeaterFollow, RepeaterOptions};
use webprobe_core::redirect_follow::FollowMode;

/// What `tab` is sent with: its own settings, or Repeater's.
pub(crate) fn of_tab(app: &App, tab: u64) -> RepeaterOptions {
    let own = app.rops.tab_options.get(&tab).copied();
    own.unwrap_or_else(|| common(app))
}

/// Repeater's own settings: its send options, and the two of them that are
/// kept elsewhere.
pub(crate) fn common(app: &App) -> RepeaterOptions {
    RepeaterOptions {
        update_content_length: app.repeater.update_cl,
        streaming_response_timeout_millis: app.shared.streaming().lock().repeater_idle_ms,
        ..app.rops.options_snapshot()
    }
}

/// Put Repeater's own settings in force.
pub(crate) fn set_common(app: &mut App, options: &RepeaterOptions) {
    app.rops.apply_options(options);
    app.repeater.update_cl = options.update_content_length;
    app.shared.streaming().lock().repeater_idle_ms = options.streaming_response_timeout_millis;
}

/// Settings as a project file holds them.
pub(crate) fn saved(options: &RepeaterOptions) -> ProjectRepeaterOptions {
    ProjectRepeaterOptions {
        update_cl: options.update_content_length,
        follow: FollowMode::from(options.follow_redirections) as u8,
        process_cookies: options.process_cookies_in_redirections,
        h2_alpn_override: options.allow_http2_alpn_override,
        h2_strip_connection: options.strip_connection_header_over_http2,
        normalize_line_endings: options.normalize_line_endings,
        enforce_protocol_in_redirections: options.enforce_protocol_in_redirections,
        reuse_h1: options.enable_http1_keep_alive,
        reuse_h2: options.enable_http2_connection_reuse,
        unpack_responses: options.unpack_gzip_deflate,
    }
}

/// The settings of a project file. The timeout of streaming responses is one
/// for all tabs and is saved elsewhere: `idle_ms`.
pub(crate) fn restored(saved: &ProjectRepeaterOptions, idle_ms: u64) -> RepeaterOptions {
    let follow = FollowMode::ALL.get(usize::from(saved.follow)).copied();
    RepeaterOptions {
        update_content_length: saved.update_cl,
        follow_redirections: follow.unwrap_or_default().into(),
        process_cookies_in_redirections: saved.process_cookies,
        allow_http2_alpn_override: saved.h2_alpn_override,
        strip_connection_header_over_http2: saved.h2_strip_connection,
        normalize_line_endings: saved.normalize_line_endings,
        enforce_protocol_in_redirections: saved.enforce_protocol_in_redirections,
        enable_http1_keep_alive: saved.reuse_h1,
        enable_http2_connection_reuse: saved.reuse_h2,
        unpack_gzip_deflate: saved.unpack_responses,
        streaming_response_timeout_millis: idle_ms,
    }
}

/// The menu of the button beside Send.
pub(crate) fn menu(ui: &mut Ui, app: &mut App, tab: u64) {
    ui.set_min_width(300.0);
    let own = app.rops.tab_options.contains_key(&tab);
    let before = of_tab(app, tab);
    let mut options = before;
    ui.label(
        RichText::new("Repeater settings for this tab")
            .strong()
            .size(13.0),
    );
    let restore = ui
        .add_enabled(own, egui::Button::new("Restore global defaults"))
        .on_hover_text("Let this tab follow Repeater's settings again")
        .clicked();
    ui.separator();
    switches(ui, &mut options);
    if restore {
        app.rops.tab_options.remove(&tab);
    } else if options != before {
        app.rops.tab_options.insert(tab, options);
    }
}

fn switches(ui: &mut Ui, options: &mut RepeaterOptions) {
    ui.checkbox(&mut options.update_content_length, "Update Content-Length");
    ui.checkbox(
        &mut options.unpack_gzip_deflate,
        "Unpack compressed responses",
    );
    ui.menu_button("Follow redirections", |ui| {
        for mode in FollowMode::ALL {
            let value = RepeaterFollow::from(mode);
            if ui
                .radio(options.follow_redirections == value, mode.label())
                .clicked()
            {
                options.follow_redirections = value;
                ui.close();
            }
        }
    });
    for (on, label) in [
        (
            &mut options.process_cookies_in_redirections,
            "Process cookies in redirections",
        ),
        (
            &mut options.enforce_protocol_in_redirections,
            "Enforce protocol choice on cross-domain redirections",
        ),
        (
            &mut options.normalize_line_endings,
            "Normalize HTTP/1 line endings",
        ),
        (
            &mut options.enable_http1_keep_alive,
            "Enable HTTP/1 connection reuse",
        ),
        (
            &mut options.enable_http2_connection_reuse,
            "Enable HTTP/2 connection reuse",
        ),
        (
            &mut options.strip_connection_header_over_http2,
            "Strip Connection header over HTTP/2",
        ),
        (
            &mut options.allow_http2_alpn_override,
            "Allow HTTP/2 ALPN override",
        ),
    ] {
        ui.checkbox(on, label);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::repeater_ops::{CloseWhich, TabCommand, apply_tab_command};

    fn app() -> App {
        App::new(webprobe_core::net::Shared::in_memory())
    }

    fn ids(app: &App) -> Vec<u64> {
        app.shared.repeaters.lock().iter().map(|r| r.id).collect()
    }

    fn run(app: &mut App, at: usize, command: TabCommand) {
        app.repeater.sel = apply_tab_command(
            &app.shared,
            &mut app.rops,
            &mut app.repeater.sni,
            at,
            app.repeater.sel,
            command,
        );
    }

    /// Settings that differ from the defaults in every switch.
    fn other() -> RepeaterOptions {
        let d = RepeaterOptions::default();
        RepeaterOptions {
            allow_http2_alpn_override: !d.allow_http2_alpn_override,
            enable_http1_keep_alive: !d.enable_http1_keep_alive,
            enable_http2_connection_reuse: !d.enable_http2_connection_reuse,
            enforce_protocol_in_redirections: !d.enforce_protocol_in_redirections,
            follow_redirections: RepeaterFollow::InScope,
            normalize_line_endings: !d.normalize_line_endings,
            process_cookies_in_redirections: !d.process_cookies_in_redirections,
            streaming_response_timeout_millis: d.streaming_response_timeout_millis,
            strip_connection_header_over_http2: !d.strip_connection_header_over_http2,
            unpack_gzip_deflate: !d.unpack_gzip_deflate,
            update_content_length: !d.update_content_length,
        }
    }

    #[test]
    fn a_tab_keeps_its_own_settings_when_repeaters_change() {
        let mut app = app();
        let first = ids(&app)[0];
        run(&mut app, 0, TabCommand::Duplicate);
        let second = ids(&app)[1];
        app.rops.tab_options.insert(first, other());
        app.rops.process_cookies = true;
        assert_eq!(of_tab(&app, first), other());
        let shared = of_tab(&app, second);
        assert!(shared.process_cookies_in_redirections && shared.update_content_length);
    }

    #[test]
    fn settings_go_with_a_tab_that_is_duplicated_closed_and_reopened() {
        let mut app = app();
        let first = ids(&app)[0];
        app.rops.tab_options.insert(first, other());
        run(&mut app, 0, TabCommand::Duplicate);
        let copy = ids(&app)[1];
        assert_eq!(of_tab(&app, copy), other());
        run(&mut app, 1, TabCommand::Close(CloseWhich::This));
        assert_eq!(app.rops.tab_options.len(), 1, "a closed tab leaves none");
        run(&mut app, 0, TabCommand::Reopen);
        let again = *ids(&app).iter().find(|id| **id != first).unwrap();
        assert_eq!(of_tab(&app, again), other());
    }

    /// A project keeps the settings of each tab, and all of Repeater's own.
    #[test]
    fn a_project_keeps_the_settings_of_repeater_and_of_each_tab() {
        let mut app = app();
        run(&mut app, 0, TabCommand::Duplicate);
        let first = ids(&app)[0];
        app.rops.tab_options.insert(first, other());
        app.rops.h2_strip_connection = false;
        let data = crate::project_io::project_snapshot(&mut app);
        let mut fresh = self::app();
        crate::project_io::apply_project(&mut fresh, &data, true);
        let tabs = ids(&fresh);
        assert_eq!(of_tab(&fresh, tabs[0]), other());
        assert_eq!(fresh.rops.tab_options.len(), 1);
        assert!(!of_tab(&fresh, tabs[1]).strip_connection_header_over_http2);
    }

    /// A group is sent with the settings of each of its tabs.
    #[test]
    fn a_group_sends_each_tab_with_its_own_settings() {
        let mut app = app();
        app.shared.repeaters.lock()[0].request =
            "POST / HTTP/1.1\r\nHost: h.test\r\nContent-Length: 1\r\n\r\nbody".into();
        run(&mut app, 0, TabCommand::Duplicate);
        let tabs = ids(&app);
        webprobe_core::send_group::create_group(
            &mut app.repeater.groups.groups,
            &mut tabs.clone(),
            7,
            "g",
            0,
            &tabs,
        )
        .unwrap();
        let own = RepeaterOptions {
            update_content_length: false,
            ..Default::default()
        };
        app.rops.tab_options.insert(tabs[0], own);
        crate::repeater_groups::update_group_lengths(&mut app, 7);
        let items = crate::repeater_groups::group_items(&app, 7);
        let sent: Vec<(bool, bool)> = items
            .iter()
            .map(|i| {
                let text = String::from_utf8_lossy(&i.request);
                (
                    i.update_content_length,
                    text.contains("Content-Length: 1\r"),
                )
            })
            .collect();
        assert_eq!(sent, [(false, true), (true, false)]);
    }

    /// "Unpack compressed responses" decides, tab by tab, what a send and a
    /// group send show and keep in the tab's history.
    #[test]
    fn a_compressed_response_is_unpacked_unless_the_tab_says_no() {
        use crate::repeater_groups::{is_sending, send};
        use std::io::{Read as _, Write as _};
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), Default::default());
        gzip.write_all(b"plain words").unwrap();
        let body = gzip.finish().unwrap();
        let mut packed = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nX-Kept: 1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        packed.extend_from_slice(&body);
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let answer = packed.clone();
        let origin = std::thread::spawn(move || {
            for _ in 0..4 {
                let (mut stream, _) = l.accept().unwrap();
                let (mut seen, mut buf) = (Vec::new(), [0; 1024]);
                while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = stream.read(&mut buf).unwrap();
                    assert_ne!(n, 0);
                    seen.extend_from_slice(&buf[..n]);
                }
                stream.write_all(&answer).unwrap();
            }
        });

        let mut app = app();
        {
            let mut reps = app.shared.repeaters.lock();
            reps[0].host = "127.0.0.1".into();
            reps[0].port = port;
            reps[0].https = false;
            reps[0].request = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        }
        run(&mut app, 0, TabCommand::Duplicate);
        let tabs = ids(&app);
        let as_sent = RepeaterOptions {
            unpack_gzip_deflate: false,
            ..Default::default()
        };
        app.rops.tab_options.insert(tabs[1], as_sent);
        let wait = |app: &App, sent: usize| {
            let end = std::time::Instant::now() + std::time::Duration::from_secs(20);
            let left = |app: &App| {
                let reps = app.shared.repeaters.lock();
                reps.iter().any(|r| r.history.len() < sent)
            };
            while left(app) || is_sending(app) {
                assert!(std::time::Instant::now() < end, "no answer");
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        };
        let check = |app: &App| {
            let reps = app.shared.repeaters.lock();
            let shown = |n: usize| {
                let shown = reps[n].response.as_ref().unwrap().to_vec();
                let kept = reps[n].history.last().unwrap().response.as_ref().unwrap();
                assert_eq!(kept.to_vec(), shown);
                // The status line counts what came over the wire.
                let line = &reps[n].result_line;
                assert!(line.contains(&format!("{} bytes", packed.len())), "{line}");
                shown
            };
            let text = String::from_utf8(shown(0)).unwrap();
            assert!(text.ends_with("\r\nContent-Length: 11\r\n\r\nplain words"));
            assert!(text.contains("X-Kept: 1") && !text.contains("Content-Encoding"));
            assert_eq!(shown(1), packed);
        };
        for at in [0, 1] {
            app.repeater.sel = at;
            crate::ui::repeater_send(&mut app);
        }
        wait(&app, 1);
        check(&app);
        webprobe_core::send_group::create_group(
            &mut app.repeater.groups.groups,
            &mut tabs.clone(),
            7,
            "g",
            0,
            &tabs,
        )
        .unwrap();
        send(&mut app, 7, webprobe_core::send_group::GroupMode::Separate);
        wait(&app, 2);
        check(&app);
        origin.join().unwrap();
    }
}
