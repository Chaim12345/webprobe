// Split from ui.rs (L5, issue #35). Item bodies unchanged; visibility
// promoted to pub(crate) where siblings across the split need access.

use super::*;

// test-ca-exempt: this test asserts the constructor itself never persists.
#[test]
fn app_tests_use_an_in_memory_ca() {
    // The desktop crate compiles webprobe-core without cfg(test); its
    // dev-dependency turns on test-ca, so no app test can reach the real user
    // CA through Shared::new().
    let shared = net::Shared::new();
    assert!(shared.mitm.is_in_memory(), "app test CA must be in memory");
}

#[cfg(test)]
mod repeater_fix_tests {
    use super::*;

    /// Second review, finding 3: several links (and non-ASCII text) neither
    /// hang nor panic.
    #[test]
    fn links_in_response_walks_every_link() {
        let body = "<a href=\"http://a\"> x <a href=\"http://b\"> é <img src=\"https://c/ü\"> <a href=\"/rel\">";
        let e = net::HistEntry {
            resp_raw: Some(format!("HTTP/1.1 200 OK\r\n\r\n{body}").into()),
            ..Default::default()
        };
        assert_eq!(links_in_response(&e), "http://a\nhttp://b\nhttps://c/ü");
    }

    /// Issue #2 item 2: Cancel frees the tab at once and a late response
    /// is dropped (its generation is stale).
    #[test]
    fn cancel_abandons_the_in_flight_send() {
        let sh = net::Shared::in_memory();
        let tab = sh.repeaters.lock()[0].id;
        let r#gen = sh.rep.begin(tab);
        cancel_repeater_send(&sh, tab);
        assert_eq!(
            sh.repeaters.lock()[0].result_line,
            "Request cancelled",
            "shown in the tab's status line"
        );
        assert!(!sh.rep.is_busy());
        assert!(
            !sh.rep.is_current(r#gen),
            "the worker sees a stale generation"
        );
        // Cancel with nothing in flight changes nothing.
        sh.repeaters.lock()[0].result_line = "Done".into();
        cancel_repeater_send(&sh, tab);
        assert_eq!(sh.repeaters.lock()[0].result_line, "Done");
    }

    /// #1871: Ctrl+Space while a tab waits does not start a second send,
    /// which lost the first answer; another tab can send meanwhile.
    #[test]
    fn a_tab_that_waits_does_not_send_again_and_holds_no_other_up() {
        let mut app = App::new(net::Shared::in_memory());
        let first = app.shared.repeaters.lock()[0].id;
        let second = app.shared.rep.new_tab_id();
        {
            let mut reps = app.shared.repeaters.lock();
            let request = "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
            reps[0].host = "127.0.0.1".into();
            reps[0].request = request.into();
            // Port 1 refuses: the send begins and ends at once.
            let tab = crate::repeater_ops::new_tab(second, "127.0.0.1", 1, false, request.into());
            reps.push(tab);
        }
        let waiting = app.shared.rep.begin(first);
        app.repeater.sel = 0;
        repeater_send(&mut app);
        assert!(app.shared.rep.is_current(waiting), "still the first send");
        assert_eq!(app.shared.rep.generation(), waiting);
        app.repeater.sel = 1;
        repeater_send(&mut app);
        assert_eq!(
            app.shared.rep.generation(),
            waiting + 1,
            "the other tab sent"
        );
        assert!(app.shared.rep.is_current(waiting));
        cancel_repeater_send(&app.shared, first);
    }

    fn install_probe_header(sh: &std::sync::Arc<net::Shared>) {
        use webprobe_core::ext_host::{
            self, Annotations, HttpService, LoadedExtension, ProxyAction, ProxyHooks,
        };
        struct AddHeader;
        impl ProxyHooks for AddHeader {
            fn extension_name(&self) -> &str {
                "append probe header"
            }
            fn handle_http_request(
                &self,
                _: &str,
                _: &HttpService,
                req: &mut Vec<u8>,
                _: &mut Annotations,
            ) -> ProxyAction {
                let i = req.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
                req.splice(i..i, b"\r\nX-Parity-Probe: 1".iter().copied());
                ProxyAction::Continue
            }
        }
        ext_host::with_host(sh, |h| h.extensions.push(LoadedExtension::new(AddHeader)));
    }

    /// A handler must not rewrite the editor and feed its own edits back
    /// into the next Send. Exercise the actual asynchronous UI action twice.
    #[test]
    fn repeater_repeat_send_keeps_editor_and_wire_headers_stable() {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let origin = std::thread::spawn(move || {
            let mut requests = Vec::new();
            for _ in 0..2 {
                let (mut stream, _) = l.accept().unwrap();
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .unwrap();
                let mut req = Vec::new();
                let mut buf = [0; 2048];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = stream.read(&mut buf).unwrap();
                    assert_ne!(n, 0);
                    req.extend_from_slice(&buf[..n]);
                }
                requests.push(String::from_utf8(req).unwrap());
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .unwrap();
            }
            requests
        });
        let sh = net::Shared::in_memory();
        install_probe_header(&sh);
        let request =
            format!("GET /repeat HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
        {
            let mut tabs = sh.repeaters.lock();
            tabs[0].request = request.clone();
            tabs[0].host = "127.0.0.1".into();
            tabs[0].port = port;
        }
        let mut app = App::new(sh.clone());
        app.repeater.update_cl = false;
        app.rops.follow = crate::repeater_ops::FollowMode::Never;
        for _ in 0..2 {
            repeater_send(&mut app);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while sh.rep.is_busy() && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            assert!(!sh.rep.is_busy(), "Repeater send timed out");
            let tabs = sh.repeaters.lock();
            assert!(
                tabs[0].result_line.starts_with("Done"),
                "{}",
                tabs[0].result_line
            );
            assert_eq!(
                tabs[0].request, request,
                "handler edits must not replace the editor"
            );
        }
        let requests = origin.join().unwrap();
        for req in &requests {
            assert_eq!(req.matches("X-Parity-Probe: 1").count(), 1, "{req}");
        }
        assert_eq!(requests[0], requests[1]);
    }

    /// Real Burp's Follow Always measurement: header counts are 1 then 2,
    /// but the editor stays on the original request, including on re-send.
    #[test]
    fn repeater_follow_always_keeps_editor_unchanged_and_inherits_handler_headers() {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let origin = std::thread::spawn(move || {
            let mut requests = Vec::new();
            for hop in 0..4 {
                let (mut stream, _) = l.accept().unwrap();
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .unwrap();
                let mut req = Vec::new();
                let mut buf = [0; 2048];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = stream.read(&mut buf).unwrap();
                    assert_ne!(n, 0);
                    req.extend_from_slice(&buf[..n]);
                }
                requests.push(String::from_utf8(req).unwrap());
                let response: &[u8] = if hop % 2 == 0 {
                    b"HTTP/1.1 302 Found\r\nLocation: /finish\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                };
                stream.write_all(response).unwrap();
            }
            requests
        });
        let sh = net::Shared::in_memory();
        install_probe_header(&sh);
        let request =
            format!("GET /start HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
        {
            let mut tabs = sh.repeaters.lock();
            tabs[0].request = request.clone();
            tabs[0].host = "127.0.0.1".into();
            tabs[0].port = port;
        }
        let mut app = App::new(sh.clone());
        app.repeater.update_cl = false;
        app.rops.follow = crate::repeater_ops::FollowMode::Always;
        for _ in 0..2 {
            repeater_send(&mut app);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while sh.rep.is_busy() && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            assert!(!sh.rep.is_busy(), "Repeater send timed out");
            let tabs = sh.repeaters.lock();
            assert!(
                tabs[0]
                    .result_line
                    .starts_with("Done (followed 1 redirection)"),
                "{}",
                tabs[0].result_line
            );
            assert_eq!(tabs[0].request.as_bytes(), request.as_bytes());
            assert_eq!((tabs[0].host.as_str(), tabs[0].port), ("127.0.0.1", port));
        }
        let requests = origin.join().unwrap();
        for (i, req) in requests.iter().enumerate() {
            let expected_path = if i % 2 == 0 { "/start" } else { "/finish" };
            assert!(
                req.starts_with(&format!("GET {expected_path} HTTP/1.1\r\n")),
                "{req}"
            );
            assert_eq!(req.matches("X-Parity-Probe: 1").count(), 1 + i % 2, "{req}");
        }
        assert_eq!(requests[0], requests[2]);
        assert_eq!(requests[1], requests[3]);
    }

    /// Stop an automatic cross-origin chain on a relative redirect, then
    /// exercise the real manual Follow path. Editor stays at hop 0 until clicked.
    #[test]
    fn repeater_manual_follow_uses_last_response_origin_and_path() {
        use std::io::{Read, Write};
        fn request(stream: &mut std::net::TcpStream) -> String {
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let mut raw = Vec::new();
            let mut buf = [0; 2048];
            while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = stream.read(&mut buf).unwrap();
                assert_ne!(n, 0);
                raw.extend_from_slice(&buf[..n]);
            }
            String::from_utf8(raw).unwrap()
        }
        fn run(mode: crate::repeater_ops::FollowMode) {
            let a = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let b = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let (pa, pb) = (
                a.local_addr().unwrap().port(),
                b.local_addr().unwrap().port(),
            );
            let origin_a = std::thread::spawn(move || {
                let (mut stream, _) = a.accept().unwrap();
                let initial = request(&mut stream);
                assert!(initial.starts_with("GET /a/start "));
                assert_eq!(initial.matches("X-Parity-Probe: 1").count(), 1);
                write!(stream, "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{pb}/b/step\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
            });
            let origin_b = std::thread::spawn(move || {
                let (mut stream, _) = b.accept().unwrap();
                let middle = request(&mut stream);
                assert!(middle.starts_with("GET /b/step "));
                assert_eq!(middle.matches("X-Parity-Probe: 1").count(), 1);
                stream.write_all(b"HTTP/1.1 302 Found\r\nLocation: next\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
                drop(stream);
                let (mut stream, _) = b.accept().unwrap();
                let final_request = request(&mut stream);
                assert_eq!(final_request.matches("X-Parity-Probe: 1").count(), 2);
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .unwrap();
                final_request
            });
            let sh = net::Shared::in_memory();
            install_probe_header(&sh);
            sh.scope
                .lock()
                .push(net::ScopeRule::include("/b/step", false));
            let original = format!(
                "GET /a/start HTTP/1.1\r\nHost: 127.0.0.1:{pa}\r\nConnection: close\r\n\r\n"
            );
            {
                let mut tabs = sh.repeaters.lock();
                tabs[0].host = "127.0.0.1".into();
                tabs[0].port = pa;
                tabs[0].request = original.clone();
            }
            let mut app = App::new(sh.clone());
            app.repeater.update_cl = false;
            app.rops.follow = mode;
            repeater_send(&mut app);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while sh.rep.is_busy() && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            assert!(!sh.rep.is_busy());
            {
                let tabs = sh.repeaters.lock();
                assert_eq!(tabs[0].request, original);
                assert_eq!(tabs[0].port, pa);
                assert!(tabs[0].result_line.starts_with("Done"));
            }
            assert!(crate::repeater_ops::can_follow(&mut app));
            assert!(crate::repeater_ops::load_redirect(&mut app));
            {
                let tabs = sh.repeaters.lock();
                assert_eq!(tabs[0].port, pb, "manual Follow must use hop 1's origin");
                let expected = if mode == crate::repeater_ops::FollowMode::OnSite {
                    "/b/step"
                } else {
                    "/b/next"
                };
                assert!(
                    tabs[0]
                        .request
                        .starts_with(&format!("GET {expected} HTTP/1.1\r\n")),
                    "{}",
                    tabs[0].request
                );
                if mode == crate::repeater_ops::FollowMode::OnSite {
                    assert!(!tabs[0].request.contains("X-Parity-Probe"));
                }
                assert!(
                    tabs[0]
                        .request
                        .contains(&format!("Host: 127.0.0.1:{pb}\r\n"))
                );
            }
            let clicked_request = sh.repeaters.lock()[0].request.clone();
            repeater_send(&mut app);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while sh.rep.is_busy() && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            assert!(!sh.rep.is_busy());
            assert_eq!(sh.repeaters.lock()[0].request, clicked_request);
            origin_a.join().unwrap();
            assert!(
                origin_b
                    .join()
                    .unwrap()
                    .starts_with("GET /b/next HTTP/1.1\r\n")
            );
        }
        run(crate::repeater_ops::FollowMode::InScope);
        run(crate::repeater_ops::FollowMode::OnSite);
    }

    /// Issue #2 item 1: tab numbers are never reused, so routing by id can
    /// not hit a different tab after a close.
    #[test]
    fn repeater_tab_ids_are_never_reused() {
        let sh = net::Shared::in_memory();
        let first = sh.repeaters.lock()[0].id;
        let a = sh.rep.new_tab_id();
        let b = sh.rep.new_tab_id();
        assert!(a != first && b != a && b != first);
    }
}

/// A history that holds `rows`.
fn history_of(rows: &[net::HistRow]) -> webprobe_core::history::ProxyHistory {
    let history = webprobe_core::history::ProxyHistory::default();
    history.extend(rows.iter().map(|e| net::HistEntry::clone(e)));
    history
}

/// The table's rows for a history that holds `rows`.
fn view_of(
    rows: &[net::HistRow],
    keep: impl Fn(&webprobe_core::history::Row) -> bool,
    sort: &crate::table::TableState,
    custom: Option<&dyn Fn(u64) -> String>,
) -> Vec<u64> {
    history_view(&history_of(rows), || false, keep, sort, custom).0
}

#[cfg(test)]
mod suite {
    use super::{
        history_cache_key, history_drop_cached, history_new_rows, history_of, history_view, view_of,
    };
    use crate::net::HistEntry;
    use crate::table::TableState;

    fn entry(id: u64, host: &str) -> HistEntry {
        HistEntry {
            mime_memo: Default::default(),
            id,
            ts: 0,
            item_uuid: None,
            method: "GET".to_string(),
            host: host.to_string(),
            port: 80,
            path: "/".to_string(),
            status: "200".to_string(),
            resp_len: 0,
            req_raw: Vec::new().into(),
            resp_raw: None,
            https: false,
            note: None,
            highlight: None,
            audited: false,
            params: false,
            edited: false,
            orig_req: None,
            orig_resp: None,
            extension: String::new(),
            title: String::new(),
            cookies: String::new(),
            listener_port: 0,
            ip: String::new(),
            diffs: None,
            source: Default::default(),
            timing: None,
        }
    }

    /// [`entry`] as the history holds it.
    fn row(id: u64, host: &str) -> crate::net::HistRow {
        entry(id, host).into()
    }

    #[test]
    fn history_view_keeps_every_match_and_new_rows_go_on_top() {
        let history: Vec<_> = (1..=1500u64)
            .map(|id| {
                row(
                    id,
                    if id == 1 {
                        "old.example"
                    } else {
                        "other.example"
                    },
                )
            })
            .collect();
        // The only match is the oldest entry.
        let rows = view_of(
            &history,
            |e| e.host().contains("old.example"),
            &TableState::new(),
            None,
        );
        assert_eq!(rows, [1]);
        // No cap: all 1500 rows, newest first.
        let rows = view_of(&history, |_| true, &TableState::new(), None);
        assert_eq!(rows.len(), 1500);
        assert_eq!((rows[0], rows[1499]), (1500, 1));
        // Appended rows, filtered and newest first, are what an incremental
        // update puts on top: the result equals a full rebuild.
        let keep = |e: &webprobe_core::history::Row| e.host().contains("old.example");
        let growing = history_of(&history);
        let sort = TableState::new();
        let (before, mut at) = history_view(&growing, || false, keep, &sort, None);
        growing.extend(
            (1501..=1505u64).map(|id| entry(id, if id % 2 == 0 { "old.example" } else { "x" })),
        );
        let mut incremental =
            history_new_rows(&growing, &mut at, keep).expect("no row before them went");
        incremental.extend(before);
        let full = history_view(&growing, || false, keep, &sort, None).0;
        assert_eq!(incremental, full);
        assert_eq!(full, [1504, 1502, 1]);
        // Nothing new is no rows; a row gone from those read is a new build.
        let left = |at: &mut _| history_new_rows(&growing, at, keep).map(|rows| rows.len());
        assert_eq!(left(&mut at), Some(0));
        growing.retain(|e| e.id != 7);
        assert_eq!(left(&mut at), None);
    }

    /// #914: the scope is a cache input only while "in scope only" is on.
    #[test]
    fn history_cache_key_takes_the_scope_only_when_in_scope_only() {
        use crate::history_filter::HistoryFilter;
        use crate::net::{ScopeRule, ScopeRules};
        let a = ScopeRules::new(vec![ScopeRule::include("a.test", false)]);
        let b = ScopeRules::new(vec![ScopeRule::include("b.test", false)]);
        let on = HistoryFilter {
            in_scope_only: true,
            ..Default::default()
        };
        assert_ne!(
            history_cache_key(&on, 0, false, 0, 0, Some(&a)),
            history_cache_key(&on, 0, false, 0, 0, Some(&b))
        );
        let off = HistoryFilter::default();
        assert_eq!(
            history_cache_key(&off, 0, false, 0, 0, Some(&a)),
            history_cache_key(&off, 0, false, 0, 0, Some(&b)),
            "a scope edit must not invalidate the view while the filter is off"
        );
    }

    /// #913: a row that arrived during a rebuild is in both lists; the
    /// cached copy is kept and the fresh copy is dropped.
    #[test]
    fn a_row_in_the_cached_view_is_not_merged_twice() {
        let cached: std::collections::HashSet<u64> = [1, 2].into();
        assert_eq!(history_drop_cached(&cached, vec![2, 3]), [3]);
        assert_eq!(history_drop_cached(&Default::default(), vec![4]), [4]);
    }

    /// Concurrent exchanges are numbered when they start and appended when
    /// they end, so id 5 can land after id 6. The later, lower id is a new
    /// row, not one the cache holds.
    #[test]
    fn a_lower_id_appended_after_a_higher_one_is_kept() {
        let cached: std::collections::HashSet<u64> = [4, 6].into();
        assert_eq!(history_drop_cached(&cached, vec![5]), [5]);
    }

    /// #1063: the dedup is correct on a large view kept up across many
    /// single-row updates, and keeps exactly the new row each time. (It costs
    /// the size of the new rows by construction: the id set persists.)
    #[test]
    fn dropping_cached_rows_does_not_scale_with_the_view() {
        let mut cached: std::collections::HashSet<u64> = (1..=200_000u64).collect();
        let mut max_id = 200_000u64;
        for i in 0..20_000u64 {
            let next = max_id + 1;
            let kept = history_drop_cached(&cached, vec![next, next - 1]);
            assert_eq!(kept, [next], "update {i}");
            cached.extend(kept);
            max_id = next;
        }
    }

    #[test]
    fn history_sorts_by_method_before_limiting() {
        let mut history: Vec<_> = (1..=5).map(|id| row(id, "example.test")).collect();
        std::sync::Arc::make_mut(&mut history[0]).method = "POST".to_string();
        let mut state = TableState::new();
        state.sort_col = 2; // Method (Burp column order: #, Host, Method, ...)
        state.sort_asc = true;
        let rows = view_of(&history, |_| true, &state, None);
        // Ascending by method: GET rows keep newest-first order, POST sorts last.
        assert_eq!(rows, [5, 4, 3, 2, 1]);
    }

    /// R-16: the Bambda custom column is the last column and sorts on the
    /// text the script returned, not on the recorded message.
    #[test]
    fn history_sorts_by_the_bambda_custom_column() {
        let history: Vec<_> = (1..=3).map(|id| row(id, "example.test")).collect();
        let mut state = TableState::new();
        state.sort_col = 22; // the custom column is appended after the 22 built-in ones
        state.sort_asc = true;
        let custom = |id: u64| match id {
            1 => "c".to_string(),
            2 => "a".to_string(),
            _ => "b".to_string(),
        };
        let rows = view_of(&history, |_| true, &state, Some(&custom));
        assert_eq!(rows, [2, 3, 1]);
        // Without a run the column sorts as an empty string, so nothing moves.
        let rows = view_of(&history, |_| true, &state, None);
        assert_eq!(rows, [3, 2, 1]);
    }

    #[test]
    fn csrf_poc_replays_the_body() {
        let e = crate::net::HistEntry {
            method: "POST".into(),
            host: "h".into(),
            port: 80,
            path: "/change".into(),
            req_raw: b"POST /change HTTP/1.1\r\nHost: h\r\n\r\nemail=a%40b.c&x=1"
                .to_vec()
                .into(),
            ..Default::default()
        };
        let html = crate::ui::csrf_poc_html(&e);
        assert!(
            html.contains("action=\"http://h/change\"")
                && html.contains("name=\"email\" value=\"a@b.c\""),
            "{html}"
        );
    }

    /// #1878: the page sends the message it was made from, or says what
    /// differs; the body is not split at "&" whatever its type.
    #[test]
    fn a_csrf_page_follows_the_type_of_the_body() {
        let page = |method: &str, kind: &str, body: &[u8]| {
            let mut raw = format!("{method} /c HTTP/1.1\r\nHost: h\r\n").into_bytes();
            if !kind.is_empty() {
                raw.extend_from_slice(format!("Content-Type: {kind}\r\n").as_bytes());
            }
            raw.extend_from_slice(b"\r\n");
            raw.extend_from_slice(body);
            crate::ui::csrf_poc_html(&crate::net::HistEntry {
                method: method.into(),
                host: "h".into(),
                port: 80,
                path: "/c".into(),
                req_raw: raw.into(),
                ..Default::default()
            })
        };
        let form = page("POST", "application/x-www-form-urlencoded", b"a=1+2%2B3&b");
        assert!(form.contains("name=\"a\" value=\"1 2+3\""), "{form}");
        assert!(form.contains("name=\"b\" value=\"\""), "{form}");
        assert_eq!(form.matches("<!--").count(), 1, "{form}");
        assert!(!form.contains("enctype"), "{form}");

        let json = page("PUT", "application/json", br#"{"q":"a&b-->"}"#);
        assert!(json.contains("enctype=\"text/plain\""), "{json}");
        assert!(
            json.contains("name=\"{&quot;q&quot;:&quot;a&amp;b--&gt;&quot;}\" value=\"\""),
            "{json}"
        );
        // The method, the type and the added "=".
        assert_eq!(json.matches("<!--").count(), 4, "{json}");

        let multipart = b"--B\r\nContent-Disposition: form-data; name=\"n\"\r\n\r\nx&y\r\n\
            --B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.png\"\r\n\
            Content-Type: image/png\r\n\r\n\xff\x00\r\n--B--\r\n";
        let parts = page("POST", "multipart/form-data; boundary=B", multipart);
        assert!(parts.contains("enctype=\"multipart/form-data\""), "{parts}");
        assert!(parts.contains("name=\"n\" value=\"x&amp;y\""), "{parts}");
        assert!(parts.contains("type=\"file\" name=\"f\""), "{parts}");
        assert!(parts.contains("atob(\"/wA=\")"), "{parts}");
        assert!(
            parts.contains("new File([bytes], \"a.png\", { type: \"image/png\" })"),
            "{parts}"
        );
        assert!(parts.contains("elements[1].files"), "{parts}");
        assert_eq!(parts.matches("<!--").count(), 1, "{parts}");

        let binary = page("POST", "application/octet-stream", b"\xff\xfe=");
        assert!(binary.contains("not UTF-8 text"), "{binary}");
    }

    #[test]
    fn add_marker_wraps_the_selection() {
        assert_eq!(
            crate::ui::add_marker("q=apple", (2, 7)),
            "q=\u{00A7}apple\u{00A7}"
        );
        assert_eq!(crate::ui::add_marker("ab", (1, 1)), "a\u{00A7}\u{00A7}b");
    }

    /// AR-09: two proxied requests (absolute form, Proxy-Connection) whose
    /// binary bodies read as the same lossy text each get their own bytes
    /// back when their tool text is sent.
    #[test]
    fn tool_requests_with_the_same_lossy_body_keep_their_own_bytes() {
        let raw = |path: &str, body: u8| {
            let mut r = format!(
                "POST http://h:1{path} HTTP/1.1\r\nHost: h:1\r\nProxy-Connection: Keep-Alive\r\n\r\n"
            )
            .into_bytes();
            r.push(body);
            r
        };
        let a = crate::ui::request_for_tools(&raw("/ar09-tool-a", 0xff));
        let b = crate::ui::request_for_tools(&raw("/ar09-tool-b", 0xfe));
        assert!(a.ends_with('\u{fffd}') && b.ends_with('\u{fffd}'));
        let sent_a = webprobe_core::util::restore_binary_body(a.as_bytes());
        let sent_b = webprobe_core::util::restore_binary_body(b.as_bytes());
        assert_eq!(
            sent_a.last(),
            Some(&0xff),
            "the first tab sends its own byte"
        );
        assert_eq!(sent_b.last(), Some(&0xfe));
        assert!(sent_a.starts_with(b"POST /ar09-tool-a HTTP/1.1\r\n"));
    }

    #[test]
    fn tools_get_origin_form_without_proxy_connection() {
        let r = crate::ui::request_for_tools(b"GET http://h:1/a?b=1 HTTP/1.1\r\nHost: h:1\r\nProxy-Connection: Keep-Alive\r\nAccept: */*\r\n\r\n");
        assert_eq!(r, "GET /a?b=1 HTTP/1.1\r\nHost: h:1\r\nAccept: */*\r\n\r\n");
    }

    #[test]
    fn repeater_updates_content_length() {
        let r = crate::ui::update_content_length(
            "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\n\r\nabcd",
        );
        assert!(r.contains("Content-Length: 4\r\n"), "{r}");
        let g = crate::ui::update_content_length("GET / HTTP/1.1\r\nHost: a\r\n\r\n");
        assert!(!g.contains("Content-Length"));
    }

    /// AR-09: Comparer keeps the bytes of a binary item, so two responses
    /// whose text is the same lossy string still compare as different.
    #[test]
    fn comparer_keeps_the_bytes_of_binary_items() {
        let mut c = crate::tool_state::ComparerState::default();
        c.items.push("text".into());
        c.push_bytes(b"HTTP/1.1 200 OK\r\n\r\n\x00\xfe\xff");
        c.push_bytes(b"HTTP/1.1 200 OK\r\n\r\n\x00\xfd\xff");
        c.push_bytes(b"plain");
        assert_eq!(c.items[1], c.items[2], "the same lossy text");
        assert_eq!((c.len_of(0), c.len_of(1), c.len_of(3)), (4, 22, 5));
        assert_eq!(c.bytes_of(0), b"text");
        let cmp =
            crate::compare::compare(&c.bytes_of(1), &c.bytes_of(2), crate::compare::Unit::Bytes);
        assert_eq!(cmp.differences, 1);
        c.remove(1);
        assert_eq!(c.bytes_of(1).last(), Some(&0xff));
        assert_eq!(c.bytes_of(1)[20], 0xfd, "bytes follow their item");
        c.set_items(vec!["a".into()]);
        assert_eq!(c.bytes_of(0), b"a");
    }

    /// AR-09: the bytes of a binary Comparer item are saved with the project
    /// and come back; an older project (no bytes) and bytes that do not match
    /// their item load as plain text.
    #[test]
    fn comparer_keeps_the_bytes_of_binary_items_across_a_project_save() {
        let mut c = crate::tool_state::ComparerState::default();
        assert!(c.saved_raws().is_empty(), "nothing saved when empty");
        c.push_bytes(b"text");
        assert!(c.saved_raws().is_empty(), "nothing saved for plain text");
        c.push_bytes(&[0x00, 0xfe, 0xff, 0x41]);
        c.push_bytes(&[0x00, 0xfd, 0xff, 0x41]);
        let saved = c.saved_raws();
        assert_eq!(saved.len(), 3);
        assert_eq!(saved[0], None);
        // Through the project file's own JSON.
        let editors = webprobe_core::project::ProjectEditors {
            comparer_items: c.items.clone(),
            comparer_raws: saved,
            ..Default::default()
        };
        let json = serde_json::to_string(&editors).unwrap();
        let back: webprobe_core::project::ProjectEditors = serde_json::from_str(&json).unwrap();
        let mut loaded = crate::tool_state::ComparerState::default();
        loaded.set_items_with_raws(back.comparer_items, &back.comparer_raws);
        assert_eq!(loaded.bytes_of(0), b"text");
        assert_eq!(loaded.bytes_of(1), [0x00, 0xfe, 0xff, 0x41]);
        assert_eq!(loaded.bytes_of(2), [0x00, 0xfd, 0xff, 0x41]);
        assert_eq!(loaded.items[1], loaded.items[2], "the same lossy text");
        let cmp = crate::compare::compare(
            &loaded.bytes_of(1),
            &loaded.bytes_of(2),
            crate::compare::Unit::Bytes,
        );
        assert_eq!(cmp.differences, 1, "still told apart after a reload");
        // Through the app's own snapshot and apply of a project.
        let mut app = crate::App::new(webprobe_core::net::Shared::in_memory());
        app.comparer.push_bytes(&[0x00, 0xfe, 0xff, 0x41]);
        app.comparer.push_bytes(&[0x00, 0xfd, 0xff, 0x41]);
        let data = crate::project_io::project_snapshot(&mut app);
        let mut other = crate::App::new(webprobe_core::net::Shared::in_memory());
        crate::project_io::apply_project(&mut other, &data, true);
        assert_eq!(other.comparer.bytes_of(0), [0x00, 0xfe, 0xff, 0x41]);
        assert_eq!(other.comparer.bytes_of(1), [0x00, 0xfd, 0xff, 0x41]);
        // An older project has no bytes: the items are their text.
        let old: webprobe_core::project::ProjectEditors =
            serde_json::from_str(r#"{"comparer_items":["a","b"]}"#).unwrap();
        assert!(old.comparer_raws.is_empty());
        loaded.set_items_with_raws(old.comparer_items, &old.comparer_raws);
        assert_eq!(loaded.bytes_of(1), b"b");
        // Bytes that are not the item's text, or not base64, are dropped.
        let wrong = vec![Some(crate::util::b64_encode(&[0xff, 0xfe]))];
        loaded.set_items_with_raws(vec!["other".into()], &wrong);
        assert_eq!(loaded.bytes_of(0), b"other");
        loaded.set_items_with_raws(vec!["x".into()], &[Some("not base64!".into())]);
        assert_eq!(loaded.bytes_of(0), b"x");
    }

    /// AR-09: a byte typed in the Hex tab that is not UTF-8 shows as one
    /// replacement character (three bytes of text); the header must count
    /// the byte that is sent.
    #[test]
    fn repeater_content_length_counts_the_bytes_of_a_binary_body() {
        let mut t = String::from("POST /cl-bin HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\nA");
        let at = t.len() - 1;
        assert!(crate::msgpane::set_hex_byte(&mut t, at, "ff"));
        let r = crate::ui::update_content_length(&t);
        assert!(r.contains("Content-Length: 1\r\n"), "{r}");
        assert_eq!(
            crate::msgpane::hex_bytes(&r).last(),
            Some(&0xff),
            "the body is still sent as typed"
        );
    }

    #[test]
    fn a_sort_sees_the_whole_history() {
        let mut history: Vec<_> = (1..=1500u64).map(|id| row(id, "example.test")).collect();
        std::sync::Arc::make_mut(&mut history[0]).method = "POST".to_string(); // the oldest entry
        let mut state = TableState::new();
        state.sort_col = 2; // Method
        state.sort_asc = false; // POST first
        let rows = view_of(&history, |_| true, &state, None);
        assert_eq!(rows.len(), 1500);
        assert_eq!(rows[0], 1, "the sort must see the whole list");
    }
}

#[cfg(test)]
mod logger_menu_tests {
    use super::*;

    fn tool_row() -> crate::logger::LogEntry {
        crate::logger::LogEntry {
            id: 7,
            method: "GET".into(),
            host: "example.test".into(),
            port: 8443,
            https: true,
            path: "/a?x=1".into(),
            tool: "Repeater".into(),
            request: Some(b"GET /a?x=1 HTTP/1.1\r\nHost: example.test\r\n\r\n"[..].into()),
            response: Some(b"HTTP/1.1 200 OK\r\n\r\nhi"[..].into()),
            ..Default::default()
        }
    }

    /// As in Burp, sending leaves the user where they are: the tool's tab is
    /// marked until it is opened. A setting opens the tool.
    #[test]
    fn sending_marks_the_tool_and_stays() {
        let mut app = App::new(net::Shared::in_memory());
        app.tab = Tab::Logger;
        let e = log_row_entry(&app.shared, &tool_row()).unwrap();
        let ctx = egui::Context::default();
        logger_command(&mut app, &e, "repeater");
        logger_command(&mut app, &e, "repeater");
        logger_command(&mut app, &e, "cmp_req");
        assert!(app.tab == Tab::Logger);
        assert_eq!(app.shell.arrivals, [Tab::Repeater, Tab::Comparer]);
        app.tab = Tab::Repeater;
        let out = ctx.run_ui(Default::default(), |ui| show(&mut app, ui));
        out.drop_without_applying_deltas();
        assert_eq!(app.shell.arrivals, [Tab::Comparer]);
        // What is sent to the tool on the screen is seen.
        logger_command(&mut app, &e, "repeater");
        assert_eq!(app.shell.arrivals, [Tab::Comparer]);
        // A test's settings are its thread's own.
        let before = crate::ui_prefs::get();
        crate::ui_prefs::set(crate::ui_prefs::UiPrefs {
            open_tool_on_send: true,
            ..before.clone()
        });
        logger_command(&mut app, &e, "intruder");
        crate::ui_prefs::set(before);
        assert!(app.tab == Tab::Intruder);
    }

    /// Logger rows offer the Proxy history Send-to commands (Burp parity).
    #[test]
    fn logger_menu_lists_burp_send_to_actions() {
        let labels: Vec<&str> = LOGGER_MENU.iter().map(|(l, _)| *l).collect();
        for want in [
            "Send to Organizer\tCtrl+O",
            "Send to Repeater\tCtrl+R",
            "Send to Intruder\tCtrl+I",
            "Send to Sequencer",
            "Send to Comparer (request)",
            "Send to Comparer (response)",
            "Add to scope",
            "Scan",
        ] {
            assert!(labels.contains(&want), "missing {want}");
        }
    }

    /// Several selected rows go to a tool together, in the table's order.
    #[test]
    fn several_logger_rows_are_sent_together() {
        let mut app = App::new(net::Shared::in_memory());
        let entries: Vec<_> = (["/a", "/b", "/c"].iter())
            .map(|path| {
                let request = format!("GET {path} HTTP/1.1\r\nHost: example.test\r\n\r\n");
                crate::view_menu::exchange("example.test", 443, true, request.as_bytes(), None)
            })
            .collect();
        logger_rows_command(&mut app, entries.clone(), "organizer");
        logger_rows_command(&mut app, entries, "cmp_req");
        crate::item_commands::settle(&mut app);
        let organizer = app.shared.organizer();
        let paths: Vec<_> = (organizer.lock().items.iter())
            .map(|item| {
                item.request
                    .split(' ')
                    .nth(1)
                    .unwrap_or_default()
                    .to_string()
            })
            .collect();
        assert_eq!(paths, ["/a", "/b", "/c"]);
        assert_eq!(app.comparer.items.len(), 3);
    }

    /// The row menu of the Organizer acts on every selected item; Undo brings
    /// them all back.
    #[test]
    fn organizer_commands_act_on_the_selected_items() {
        let mut app = App::new(net::Shared::in_memory());
        let slot = app.shared.organizer();
        let ids: Vec<u64> = (["/a", "/b", "/c"].iter())
            .map(|path| {
                let request = format!("GET {path} HTTP/1.1\r\nHost: h.test\r\n\r\n");
                slot.lock().add("", "", &request, "", 1)
            })
            .collect();
        let ctx = egui::Context::default();
        organizer_items_action(&mut app, &ctx, &ids[1..], ids[1], "cmp_req");
        crate::item_commands::settle(&mut app);
        assert_eq!(app.comparer.items.len(), 2);
        let mut run = |cmd| {
            let out = ctx.run_ui(Default::default(), |ui| {
                organizer_items_action(&mut app, ui.ctx(), &ids[1..], ids[1], cmd);
            });
            let copied = out.platform_output.commands.clone();
            out.drop_without_applying_deltas();
            copied
        };
        let copied = run("copy_url");
        let [egui::OutputCommand::CopyText(text)] = &copied[..] else {
            panic!("{copied:?}");
        };
        assert_eq!(text.lines().count(), 2, "{text}");
        run("delete");
        assert_eq!(slot.lock().items.len(), 1);
        // The search finds an item by what its request says.
        app.org.search = "/A HTTP".into();
        let key = app.org.key(0, None);
        assert!(key.keeps(&slot.lock().items[0]));
        app.org.search = "/b".into();
        let key = app.org.key(0, None);
        assert!(!key.keeps(&slot.lock().items[0]));
    }

    #[test]
    fn logger_tool_row_sends_to_organizer_repeater_intruder() {
        let mut app = App::new(net::Shared::in_memory());
        let row = tool_row();
        let e = log_row_entry(&app.shared, &row).expect("tool row keeps its message");
        assert!(e.https, "TLS on a non-443 port is kept");
        assert_eq!(e.port, 8443);
        assert_eq!(e.host, "example.test");
        let before = app.shared.organizer().lock().len();
        logger_command(&mut app, &e, "organizer");
        assert_eq!(app.shared.organizer().lock().len(), before + 1);
        let reps_before = app.shared.repeaters.lock().len();
        logger_command(&mut app, &e, "repeater");
        assert_eq!(app.shared.repeaters.lock().len(), reps_before + 1);
        assert!(app.shell.arrivals.contains(&Tab::Repeater));
        logger_command(&mut app, &e, "intruder");
        assert!(app.intr.req.starts_with("GET /a?x=1"));
        assert!(app.shell.arrivals.contains(&Tab::Intruder));
        logger_command(&mut app, &e, "cmp_resp");
        assert!(app.comparer.items.last().unwrap().ends_with("hi"));
    }

    #[test]
    fn logger_row_without_retained_message_has_no_entry() {
        let shared = net::Shared::in_memory();
        let mut row = crate::logger::LogEntry {
            hist_id: Some(999_999),
            ..Default::default()
        };
        assert!(log_row_entry(&shared, &row).is_none());
        row.hist_id = None;
        assert!(log_row_entry(&shared, &row).is_none());
    }

    /// #379: tabs that do not fit beside the utilities move to "»", and the
    /// project title is painted only when it clears the menus.
    #[test]
    fn tool_tabs_overflow_and_the_title_yields_when_the_window_is_narrow() {
        use super::tool_tabs::tabs_that_fit;
        let widths = [60.0, 70.0, 80.0, 90.0];
        assert_eq!(tabs_that_fit(&widths, 1000.0), 4, "all fit: no overflow");
        assert_eq!(tabs_that_fit(&widths, 300.0), 4, "exactly enough");
        // Not all fit: the "»" button's room comes out first.
        assert_eq!(tabs_that_fit(&widths, 299.0), 3);
        assert_eq!(tabs_that_fit(&widths, 200.0), 2);
        assert_eq!(tabs_that_fit(&widths, 100.0), 1);
        assert_eq!(tabs_that_fit(&widths, 20.0), 0);
        assert_eq!(tabs_that_fit(&widths, -50.0), 0);
        let bar = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(1000.0, 26.0));
        assert!(title_fits(bar, 300.0, 240.0), "room on both sides");
        assert!(!title_fits(bar, 400.0, 240.0), "menus reach the title");
        assert!(!title_fits(bar, 100.0, 980.0), "wider than the bar");
        let narrow = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(800.0, 26.0));
        assert!(
            !title_fits(narrow, 330.0, 340.0),
            "800 px: the title yields"
        );
    }

    /// #379 in real frames: at 1024x768 and 800x600 the tool tabs that are
    /// drawn all end before the utilities begin, and "»" lists the rest.
    #[test]
    fn the_header_tabs_do_not_overlap_the_utilities_at_small_sizes() {
        for (w, h) in [(1440.0_f32, 900.0_f32), (1024.0, 768.0), (800.0, 600.0)] {
            let mut app = App::new(net::Shared::in_memory());
            let ctx = egui::Context::default();
            let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(w, h));
            let mut texts: Vec<(String, egui::Rect)> = Vec::new();
            for _ in 0..3 {
                let raw = egui::RawInput {
                    screen_rect: Some(screen),
                    ..Default::default()
                };
                let out = ctx.run_ui(raw, |ui| show(&mut app, ui));
                texts.clear();
                for cs in &out.shapes {
                    if let egui::epaint::Shape::Text(t) = &cs.shape {
                        texts.push((t.galley.text().to_string(), t.visual_bounding_rect()));
                    }
                }
                out.drop_without_applying_deltas();
            }
            let find = |name: &str| texts.iter().find(|(t, _)| t == name).map(|(_, r)| *r);
            let ai = texts
                .iter()
                .find(|(t, _)| t.contains("WebProbe AI"))
                .map(|(_, r)| *r)
                .expect("the AI pill is painted");
            // The tool tabs row is below the menu bar (which has its own
            // "Intruder" and "Repeater" menus).
            let tab_rect = |name: &str| {
                texts
                    .iter()
                    .find(|(t, r)| t == name && r.min.y > 30.0 && r.max.y < 70.0)
                    .map(|(_, r)| *r)
            };
            let drawn: Vec<&str> = TABS
                .iter()
                .map(|(n, _)| *n)
                .filter(|n| tab_rect(n).is_some())
                .collect();
            assert!(!drawn.is_empty(), "{w}x{h}: some tabs are drawn");
            for name in &drawn {
                let r = tab_rect(name).unwrap();
                assert!(
                    r.max.x <= ai.min.x,
                    "{w}x{h}: {name} overlaps the utilities"
                );
            }
            let more = texts.iter().any(|(t, _)| t == "\u{bb}");
            assert_eq!(more, drawn.len() < TABS.len(), "{w}x{h}: overflow button");
            // The title never lands on the menus.
            if let Some(title) = texts.iter().find(|(t, _)| t.starts_with("WebProbe - ")) {
                let help = find("Help").expect("the Help menu is painted");
                assert!(title.1.min.x > help.max.x, "{w}x{h}: title over the menus");
            }
        }
    }

    /// A drag onto "»" opens the overflow menu, and the row under the pointer
    /// gets a horizontal drop line (the tab strip's marker is vertical).
    #[test]
    fn dragging_onto_the_overflow_button_opens_the_menu_and_marks_a_row() {
        let mut app = App::new(net::Shared::in_memory());
        let ctx = egui::Context::default();
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(800.0, 600.0));
        let frame = |events: Vec<egui::Event>, app: &mut App| {
            let raw = egui::RawInput {
                screen_rect: Some(screen),
                events,
                ..Default::default()
            };
            let out = ctx.run_ui(raw, |ui| show(app, ui));
            let mut texts: Vec<(String, egui::Rect)> = Vec::new();
            let mut lines: Vec<([egui::Pos2; 2], egui::Stroke)> = Vec::new();
            fn walk(shape: &egui::epaint::Shape, lines: &mut Vec<([egui::Pos2; 2], egui::Stroke)>) {
                match shape {
                    egui::epaint::Shape::LineSegment { points, stroke } => {
                        lines.push((*points, *stroke));
                    }
                    egui::epaint::Shape::Vec(shapes) => {
                        for shape in shapes {
                            walk(shape, lines);
                        }
                    }
                    _ => {}
                }
            }
            for cs in &out.shapes {
                if let egui::epaint::Shape::Text(t) = &cs.shape {
                    texts.push((t.galley.text().to_string(), t.visual_bounding_rect()));
                }
                walk(&cs.shape, &mut lines);
            }
            out.drop_without_applying_deltas();
            (texts, lines)
        };
        let mut settled = (Vec::new(), Vec::new());
        for _ in 0..3 {
            settled = frame(vec![], &mut app);
        }
        let (texts, _) = &settled;
        let more = texts
            .iter()
            .find(|(t, r)| t == "\u{bb}" && r.min.y > 30.0 && r.max.y < 70.0)
            .map(|(_, r)| *r)
            .expect("the overflow button is painted at 800 px");
        let hidden: Vec<String> = TABS
            .iter()
            .map(|(name, _)| (*name).to_string())
            .filter(|name| {
                !texts
                    .iter()
                    .any(|(t, r)| t == name && r.min.y > 30.0 && r.max.y < 70.0)
            })
            .collect();
        assert!(!hidden.is_empty(), "some tabs are in the overflow");
        // Menu-bar items share names with tabs (Intruder, Repeater) and sit
        // above y = 30. The dashboard also paints "Logger". An overflow row
        // is a hidden name that appears below the tab strip only once the
        // menu opens.
        let below = |texts: &[(String, egui::Rect)]| -> Vec<String> {
            texts
                .iter()
                .filter(|(t, r)| hidden.iter().any(|name| name == t) && r.min.y >= 70.0)
                .map(|(t, _)| t.clone())
                .collect()
        };
        let already = below(texts);
        let at = more.center();
        let (texts, _) = frame(vec![egui::Event::PointerMoved(at)], &mut app);
        let hovered = below(&texts);
        assert!(
            hovered.iter().all(|name| already.contains(name)),
            "hovering » without a drag leaves the menu closed (before {already:?}, after {hovered:?})"
        );
        app.shell.tab_order.drag_from = Some(0);
        let mut opened = (Vec::new(), Vec::new());
        for _ in 0..3 {
            opened = frame(vec![egui::Event::PointerMoved(at)], &mut app);
        }
        let (texts, _) = &opened;
        let row = texts
            .iter()
            .find(|(t, r)| {
                hidden.iter().any(|name| name == t)
                    && r.min.y >= 70.0
                    && !already.iter().any(|name| name == t)
            })
            .map(|(t, r)| (t.clone(), *r))
            .expect("dragging onto » opens the overflow menu");
        let on_row = row.1.center();
        let mut marked = (Vec::new(), Vec::new());
        for _ in 0..2 {
            marked = frame(vec![egui::Event::PointerMoved(on_row)], &mut app);
        }
        let (_, lines) = &marked;
        let orange = theme::c(theme::ORANGE_1);
        let drop_lines: Vec<_> = lines
            .iter()
            .filter(|(_, stroke)| (stroke.width - 2.0).abs() < 0.1 && stroke.color == orange)
            .collect();
        let horizontal = drop_lines.iter().any(|(points, _)| {
            (points[0].y - points[1].y).abs() < 0.5
                && (points[0].x - points[1].x).abs() > 4.0
                && points[0].y >= row.1.top() - 24.0
                && points[0].y <= row.1.bottom() + 24.0
        });
        assert!(horizontal, "the menu row's drop marker is horizontal");
        let vertical_on_row = drop_lines.iter().any(|(points, _)| {
            (points[0].x - points[1].x).abs() < 0.5
                && (points[0].y - points[1].y).abs() > 4.0
                && points[0].x >= row.1.left() - 4.0
                && points[0].x <= row.1.right() + 4.0
                && points[0].y.min(points[1].y) <= row.1.bottom()
                && points[0].y.max(points[1].y) >= row.1.top()
        });
        assert!(
            !vertical_on_row,
            "the menu row does not use the tab strip's vertical marker"
        );
    }

    /// #391: at a narrow Settings pane the session rule row and the cookie
    /// jar's tool rows wrap instead of running past the edge, so "Remove"
    /// and every tool checkbox stay inside the pane.
    #[test]
    fn session_rules_and_the_cookie_jar_wrap_in_a_narrow_pane() {
        let mut app = App::new(net::Shared::in_memory());
        app.shared
            .session
            .rules
            .lock()
            .push(net::SessionRule::new());
        let ctx = egui::Context::default();
        let width = 700.0_f32;
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(width, 900.0));
        let mut texts: Vec<(String, egui::Rect)> = Vec::new();
        for _ in 0..3 {
            let raw = egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            };
            let out = ctx.run_ui(raw, |ui| {
                egui::CentralPanel::default()
                    .show(ui, |ui| crate::sessions_ui::sessions(&mut app, ui));
            });
            texts.clear();
            for cs in &out.shapes {
                if let egui::epaint::Shape::Text(t) = &cs.shape {
                    texts.push((t.galley.text().to_string(), t.visual_bounding_rect()));
                }
            }
            out.drop_without_applying_deltas();
        }
        let within = |name: &str| {
            let hits: Vec<_> = texts.iter().filter(|(t, _)| t == name).collect();
            assert!(!hits.is_empty(), "{name} is painted");
            for (_, r) in hits {
                assert!(r.max.x <= width, "{name} runs past the pane: {r:?}");
            }
        };
        within("Remove");
        for tool in crate::cookie_jar::TOOLS {
            within(tool);
        }
    }

    /// #381: at 800 px the issue filter bar wraps, keeping "Group by" and
    /// its combo inside the window and together on one line.
    #[test]
    fn the_issue_filter_bar_wraps_and_keeps_group_by_together() {
        let ctx = egui::Context::default();
        let width = 800.0_f32;
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(width, 600.0));
        let mut filter = crate::issue_view::IssueFilter::default();
        let mut texts: Vec<(String, egui::Rect)> = Vec::new();
        for _ in 0..3 {
            let raw = egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            };
            let out = ctx.run_ui(raw, |ui| {
                egui::CentralPanel::default().show(ui, |ui| filter.bar(ui));
            });
            texts.clear();
            for cs in &out.shapes {
                if let egui::epaint::Shape::Text(t) = &cs.shape {
                    texts.push((t.galley.text().to_string(), t.visual_bounding_rect()));
                }
            }
            out.drop_without_applying_deltas();
        }
        let rect = |name: &str| {
            texts
                .iter()
                .find(|(t, _)| t == name)
                .map(|(_, r)| *r)
                .unwrap_or_else(|| panic!("{name} is painted: {texts:?}"))
        };
        let (label, combo) = (rect("Group by"), rect("No grouping"));
        assert!(
            combo.max.x <= width,
            "the combo runs past the window: {combo:?}"
        );
        assert!(
            (label.center().y - combo.center().y).abs() < 6.0,
            "label and combo on one line: {label:?} {combo:?}"
        );
    }

    /// #380: the Discover page scrolls, so its checklist actions stay
    /// reachable when the window is short.
    #[test]
    fn the_discover_page_scrolls_in_a_short_window() {
        let mut app = App::new(net::Shared::in_memory());
        let ctx = egui::Context::default();
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(800.0, 400.0));
        let frame = |events: Vec<egui::Event>, app: &mut App, ctx: &egui::Context| {
            let raw = egui::RawInput {
                screen_rect: Some(screen),
                events,
                ..Default::default()
            };
            let mut found: Vec<(String, egui::Rect)> = Vec::new();
            let out = ctx.run_ui(raw, |ui| {
                egui::CentralPanel::default().show(ui, |ui| discover(app, ui));
            });
            for cs in &out.shapes {
                if let egui::epaint::Shape::Text(t) = &cs.shape {
                    found.push((t.galley.text().to_string(), t.visual_bounding_rect()));
                }
            }
            out.drop_without_applying_deltas();
            found
        };
        let mut texts = Vec::new();
        for _ in 0..3 {
            texts = frame(vec![], &mut app, &ctx);
        }
        let button_y = |texts: &[(String, egui::Rect)]| {
            texts
                .iter()
                .find(|(t, _)| t == "Send sample traffic")
                .map(|(_, r)| r.min.y)
        };
        // Below the window (and so not painted at all) before scrolling.
        assert!(
            button_y(&texts).is_none_or(|y| y > 400.0),
            "visible before scrolling: {:?}",
            button_y(&texts)
        );
        // Wheel down over the page until the action comes into view (it
        // is not the last thing on the page, so stop when it shows).
        for _ in 0..24 {
            if button_y(&texts).is_some_and(|y| y < 400.0) {
                break;
            }
            let wheel = egui::Event::MouseWheel {
                unit: egui::MouseWheelUnit::Point,
                delta: egui::vec2(0.0, -60.0),
                modifiers: egui::Modifiers::NONE,
                phase: egui::TouchPhase::Move,
                source: egui::MouseWheelSource::Unknown,
            };
            texts = frame(
                vec![egui::Event::PointerMoved(egui::pos2(400.0, 200.0)), wheel],
                &mut app,
                &ctx,
            );
        }
        let after = button_y(&texts).expect("the setup action is still painted");
        assert!(after < 400.0, "scrolled into view: {after}");
    }

    /// #393: Escape closes the Intruder results window, but not while a text
    /// field has the keyboard or a popup is open.
    #[test]
    fn escape_closes_a_window_only_when_nothing_else_wants_it() {
        let ctx = egui::Context::default();
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(600.0, 400.0));
        let field = egui::Id::unique("escape_test_field");
        let mut text = String::new();
        let mut frame = |escape: bool, focus_field: bool, ctx: &egui::Context| {
            let events = if escape {
                vec![egui::Event::Key {
                    key: egui::Key::Escape,
                    physical_key: None,
                    pressed: true,
                    repeat: false,
                    modifiers: egui::Modifiers::NONE,
                }]
            } else {
                Vec::new()
            };
            let raw = egui::RawInput {
                screen_rect: Some(screen),
                events,
                ..Default::default()
            };
            let mut closes = false;
            let out = ctx.run_ui(raw, |ui| {
                egui::CentralPanel::default().show(ui, |ui| {
                    ui.add(egui::TextEdit::singleline(&mut text).id(field));
                    if focus_field {
                        ui.memory_mut(|m| m.request_focus(field));
                    }
                });
                closes = crate::intruder_ui::escape_closes_window(ctx);
            });
            out.drop_without_applying_deltas();
            closes
        };
        // Nothing focused: Escape closes the window, and only Escape does.
        frame(false, false, &ctx);
        assert!(!frame(false, false, &ctx), "no key, no close");
        assert!(frame(true, false, &ctx), "Escape closes");
        // A text field has the keyboard: Escape is its own.
        frame(false, true, &ctx);
        frame(false, true, &ctx);
        assert!(
            !frame(true, true, &ctx),
            "Escape in a text field stays there"
        );
    }

    /// #386: Settings opens with an empty search, not the one left when it
    /// was closed.
    #[test]
    fn settings_opens_with_an_empty_search() {
        let mut app = App::new(net::Shared::in_memory());
        // Closing Settings saves the session, on another thread: into a
        // scratch directory, not into the directory the tests run in.
        let scratch =
            std::env::temp_dir().join(format!("wp-settings-search-{}", std::process::id()));
        std::fs::create_dir_all(&scratch).unwrap();
        app.proj.path = scratch.join("p.json").to_string_lossy().into_owned();
        let ctx = egui::Context::default();
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(1200.0, 800.0));
        let run = |app: &mut App, ctx: &egui::Context| {
            let raw = egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            };
            let out = ctx.run_ui(raw, |ui| crate::settings_dialog::window(app, ui.ctx()));
            out.drop_without_applying_deltas();
        };
        let stored = |ctx: &egui::Context| {
            ctx.data_mut(|d| d.get_temp::<(String, u8)>(crate::settings_dialog::state_id()))
        };
        app.shell.settings_open = true;
        run(&mut app, &ctx);
        // The user types a search and picks a scope; the dialog remembers it
        // while it is open.
        ctx.data_mut(|d| {
            d.insert_temp(
                crate::settings_dialog::state_id(),
                ("hotkey".to_string(), 1u8),
            )
        });
        run(&mut app, &ctx);
        assert_eq!(stored(&ctx), Some(("hotkey".to_string(), 1)));
        // Closed (however): the next opening starts fresh.
        app.shell.settings_open = false;
        run(&mut app, &ctx);
        assert_eq!(stored(&ctx), None);
        app.shell.settings_open = true;
        run(&mut app, &ctx);
        assert_eq!(stored(&ctx), Some((String::new(), 0)));
        // #1670: closed with Escape and opened again before any frame saw
        // it closed (the gear is drawn before the window): fresh as well.
        ctx.data_mut(|d| {
            d.insert_temp(
                crate::settings_dialog::state_id(),
                ("theme".to_string(), 0u8),
            )
        });
        run(&mut app, &ctx);
        let raw = egui::RawInput {
            screen_rect: Some(screen),
            events: crate::dialog::testing::key(egui::Key::Escape),
            ..Default::default()
        };
        let out = ctx.run_ui(raw, |ui| crate::settings_dialog::window(&mut app, ui.ctx()));
        out.drop_without_applying_deltas();
        assert!(!app.shell.settings_open, "Escape closes Settings");
        app.shell.settings_open = true;
        run(&mut app, &ctx);
        assert_eq!(stored(&ctx), Some((String::new(), 0)));
    }

    /// The list of sections scrolls: it does not stretch the window past the
    /// bottom of the app, where its last sections could not be reached.
    #[test]
    fn the_settings_window_fits_in_the_app() {
        for height in [500.0, 700.0, 900.0] {
            let mut app = App::new(net::Shared::in_memory());
            app.shell.settings_open = true;
            let ctx = egui::Context::default();
            let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1440.0, height));
            for _ in 0..4 {
                let raw = egui::RawInput {
                    screen_rect: Some(screen),
                    ..Default::default()
                };
                let out = ctx.run_ui(raw, |ui| {
                    crate::settings_dialog::window(&mut app, ui.ctx());
                });
                out.drop_without_applying_deltas();
            }
            let layer = ctx.top_layer_id().expect("Settings is shown");
            let window = ctx.memory(|m| m.area_rect(layer.id)).unwrap();
            assert!(screen.contains_rect(window), "{window:?} in {height}");
        }
    }

    /// #382: the Repeater tab's close cross is big enough to find and in the
    /// ink colour on the selected tab (the others use the dim ink), and
    /// clicking it closes the tab.
    #[test]
    fn the_repeater_close_cross_is_visible_and_works() {
        let mut app = App::new(net::Shared::in_memory());
        {
            let mut reps = app.shared.repeaters.lock();
            reps.clear();
            for n in 1..=2 {
                let id = app.shared.rep.new_tab_id();
                reps.push(crate::repeater_ops::new_tab(
                    id,
                    "example.com",
                    443,
                    true,
                    format!("GET /{n} HTTP/1.1\r\nHost: example.com\r\n\r\n"),
                ));
            }
        }
        app.repeater.sel = 0;
        let ctx = egui::Context::default();
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(900.0, 300.0));
        let frame = |events: Vec<egui::Event>, app: &mut App, ctx: &egui::Context| {
            let raw = egui::RawInput {
                screen_rect: Some(screen),
                events,
                ..Default::default()
            };
            let mut crosses: Vec<(egui::Rect, egui::Color32, f32)> = Vec::new();
            let out = ctx.run_ui(raw, |ui| {
                egui::CentralPanel::default()
                    .show(ui, |ui| crate::repeater_ops::tab_strip(app, ui));
            });
            for cs in &out.shapes {
                if let egui::epaint::Shape::Text(t) = &cs.shape
                    && t.galley.text() == crate::repeater_ops::CLOSE_CROSS
                {
                    let format = &t.galley.job.sections[0].format;
                    crosses.push((t.visual_bounding_rect(), format.color, format.font_id.size));
                }
            }
            out.drop_without_applying_deltas();
            crosses
        };
        let mut crosses = Vec::new();
        for _ in 0..3 {
            crosses = frame(vec![], &mut app, &ctx);
        }
        assert_eq!(crosses.len(), 2, "{crosses:?}");
        crosses.sort_by(|a, b| a.0.min.x.total_cmp(&b.0.min.x));
        let (selected, other) = (crosses[0], crosses[1]);
        assert!(selected.2 >= 15.0 && other.2 >= 15.0, "size: {crosses:?}");
        assert_eq!(selected.1, theme::ink(), "the selected tab's cross");
        assert_eq!(other.1, theme::ink_dim(), "the other tab's cross");
        // Clicking the second cross closes the second tab.
        let at = other.0.center();
        let click = |pressed: bool| egui::Event::PointerButton {
            pos: at,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        frame(vec![egui::Event::PointerMoved(at)], &mut app, &ctx);
        frame(vec![click(true)], &mut app, &ctx);
        frame(vec![click(false)], &mut app, &ctx);
        frame(vec![], &mut app, &ctx);
        assert_eq!(app.shared.repeaters.lock().len(), 1, "one tab closed");
    }

    /// A project with no Repeater tab (a fresh temporary one, or after the
    /// last tab is closed) shows an empty state; the view used to index the
    /// empty list and panic. Send and the editor shortcuts are safe too.
    #[test]
    fn the_repeater_view_with_no_tabs_shows_an_empty_state() {
        let mut app = App::new(net::Shared::in_memory());
        app.shared.repeaters.lock().clear();
        let ctx = egui::Context::default();
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(1200.0, 800.0));
        let mut texts = String::new();
        for _ in 0..3 {
            let raw = egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            };
            let out = ctx.run_ui(raw, |ui| {
                egui::CentralPanel::default().show(ui, |ui| repeater(&mut app, ui));
            });
            texts.clear();
            for cs in &out.shapes {
                if let egui::epaint::Shape::Text(t) = &cs.shape {
                    texts.push_str(t.galley.text());
                    texts.push('\n');
                }
            }
            out.drop_without_applying_deltas();
        }
        assert!(texts.contains("No Repeater tabs"), "{texts}");
        // Nothing to send, and the helpers that index the list are guarded.
        repeater_send(&mut app);
        assert!(!app.shared.rep.is_busy());
        assert!(!crate::repeater_ops::load_redirect(&mut app));
        assert!(app.shared.repeaters.lock().is_empty());
        assert_eq!(crate::repeater_ops::selected(0, 0), None);
        assert_eq!(crate::repeater_ops::selected(5, 0), None);
        assert_eq!(crate::repeater_ops::selected(5, 3), Some(2));
        assert_eq!(crate::repeater_ops::selected(1, 3), Some(1));
    }

    /// Real egui frames: right-click a Logger row and the menu opens with
    /// Burp's Send to Organizer / Repeater entries.
    #[test]
    fn right_click_on_logger_row_opens_the_menu() {
        let mut app = App::new(net::Shared::in_memory());
        app.log.store.lock().logger.push(tool_row());
        let ctx = egui::Context::default();
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(1200.0, 800.0));
        let mut texts = String::new();
        let frame = |events: Vec<egui::Event>, app: &mut App, texts: &mut String| {
            let raw = egui::RawInput {
                screen_rect: Some(screen),
                events,
                ..Default::default()
            };
            let out = ctx.run_ui(raw, |ui| {
                egui::CentralPanel::default().show(ui, |ui| logger_view(app, ui));
            });
            texts.clear();
            for cs in &out.shapes {
                if let egui::epaint::Shape::Text(t) = &cs.shape {
                    if t.galley.text() == "GET" {
                        texts.push_str(&{
                            let c = t.visual_bounding_rect().center();
                            format!("@GET {} {}\n", c.x, c.y)
                        });
                    }
                    texts.push_str(t.galley.text());
                    texts.push('\n');
                }
            }
            out.drop_without_applying_deltas();
        };
        frame(vec![], &mut app, &mut texts);
        for _ in 0..3 {
            frame(vec![], &mut app, &mut texts);
        }
        let mut it = texts
            .split("@GET ")
            .nth(1)
            .expect("row painted")
            .split_whitespace();
        let x: f32 = it.next().unwrap().parse().unwrap();
        let y: f32 = it.next().unwrap().parse().unwrap();
        // Click the centre of the painted "GET" cell: the row's own spot.
        {
            let at = egui::pos2(x, y);
            frame(vec![egui::Event::PointerMoved(at)], &mut app, &mut texts);
            let btn = |pressed| egui::Event::PointerButton {
                pos: at,
                button: egui::PointerButton::Secondary,
                pressed,
                modifiers: Default::default(),
            };
            frame(vec![btn(true)], &mut app, &mut texts);
            frame(vec![btn(false)], &mut app, &mut texts);
            for _ in 0..3 {
                frame(vec![], &mut app, &mut texts);
            }
            assert!(
                texts.contains("Send to Organizer"),
                "right-click opens the Logger menu; sel {:?}",
                app.log.sel
            );
        }
        assert!(texts.contains("Send to Repeater"));
        assert!(texts.contains("Copy URL"));
        assert_eq!(app.log.sel, Some(1), "right-click selects the row");
    }
}

/// #2047: a held message whose body is not text goes out with its own bytes
/// and the user's edits, those made in the text and those made in the bytes.
#[test]
fn a_held_binary_message_is_forwarded_with_its_bytes_and_the_edits() {
    let message = |path: &str, body: &[u8]| {
        let head = format!("POST {path} HTTP/1.1\r\nHost: h.test\r\n\r\n");
        [head.as_bytes(), body].concat()
    };
    let mut app = crate::App::new(net::Shared::in_memory());
    let held = message("/up", b"\x89PNG\xfe");
    let (tx, rx) = std::sync::mpsc::channel();
    let kind = net::InterceptKind::Request { https: false };
    let item = net::InterceptItem::new(1, "h.test", 80, held.clone(), tx, kind);
    app.shared.intercept.queue.lock().push(item);
    let ctx = egui::Context::default();
    crate::dialog::testing::frame(&ctx, vec![], |ui| proxy::proxy_intercept(&mut app, ui));
    assert_eq!(app.icpt.cur, Some(1));
    assert_eq!(app.icpt.bytes(), held);
    app.icpt.text = app.icpt.text.replace("/up", "/on");
    assert_eq!(app.icpt.bytes(), message("/on", b"\x89PNG\xfe"));
    app.icpt.set_bytes(message("/on", b"\xffPNG\xfe"));
    crate::dialog::testing::frame(&ctx, vec![], |ui| proxy::proxy_intercept(&mut app, ui));
    let forward = crate::shortcuts::index_of("forward_intercepted_proxy_message");
    run_shortcut(&mut app, forward.unwrap());
    assert_eq!(rx.try_recv(), Ok(Some(message("/on", b"\xffPNG\xfe"))));
}

/// Ctrl+O is what the context menus print beside "Send to Organizer"; the
/// hotkey files the Repeater tab's exchange, or the selected history item.
#[test]
fn send_to_organizer_hotkey_files_the_repeater_tab_or_the_history_selection() {
    let idx = crate::shortcuts::index_of("send_to_organizer").unwrap();
    let mut app = crate::App::new(net::Shared::in_memory());
    {
        let mut reps = app.shared.repeaters.lock();
        reps[0].request = "GET /from-repeater HTTP/1.1\r\nHost: h\r\n\r\n".into();
        reps[0].response = Some(b"HTTP/1.1 204 No Content\r\n\r\n".to_vec().into());
    }
    app.tab = Tab::Repeater;
    run_shortcut(&mut app, idx);
    {
        let organizer_slot = app.shared.organizer();
        let org = organizer_slot.lock();
        let items = org.list();
        assert_eq!(items.len(), 1);
        assert!(items[0].request.starts_with("GET /from-repeater "));
        assert!(items[0].response.starts_with("HTTP/1.1 204"));
        // #931: the Tool column says where it came from.
        assert_eq!(items[0].tool, "Repeater");
    }
    // Elsewhere, with nothing selected, nothing is filed.
    app.tab = Tab::Proxy;
    app.hist.sel = None;
    run_shortcut(&mut app, idx);
    assert_eq!(app.shared.organizer().lock().len(), 1);
}

/// #1878: two tabs that read the same go to the Organizer, and on from it,
/// each with its own bytes.
#[test]
fn repeater_tabs_with_the_same_text_keep_their_bytes_in_the_organizer() {
    let mut app = crate::App::new(net::Shared::in_memory());
    let raw = |byte: u8| {
        let mut raw = b"POST /org-1878 HTTP/1.1\r\nHost: h\r\nContent-Length: 1\r\n\r\n".to_vec();
        raw.push(byte);
        raw
    };
    for byte in [0xff, 0xfe] {
        let entry = net::HistEntry {
            host: "h".into(),
            port: 8443,
            https: true,
            req_raw: raw(byte).into(),
            ..Default::default()
        };
        super::actions::send_entry_to_repeater(&mut app, &entry);
    }
    let last = app.repeater.sel;
    for (tab, byte) in [(last - 1, 0xff), (last, 0xfe)] {
        app.repeater.sel = tab;
        app.shared.repeaters.lock()[tab].response =
            Some(b"HTTP/1.1 200 OK\r\n\r\n\x89".to_vec().into());
        assert!(crate::repeater_ops::tab_to_organizer(&app));
        let entry = crate::repeater_ops::tab_entry(&app).unwrap();
        assert_eq!(entry.req_raw.to_vec(), raw(byte));
    }
    let items = app.shared.organizer().lock().items.clone();
    let [first, second] = &items[..] else {
        panic!("{items:?}");
    };
    assert_eq!(first.request, second.request, "the texts are the same");
    for (item, byte) in [(first, 0xff), (second, 0xfe)] {
        assert_eq!(item.request_bytes(), raw(byte));
        assert!(item.response_bytes().ends_with(b"\x89"));
        assert_eq!(item.http_service(), ("h".to_string(), 8443, true));
        let entry = super::views::organizer_entry(item);
        assert_eq!(entry.req_raw.to_vec(), raw(byte));
        assert!(entry.resp_raw.unwrap().ends_with(b"\x89"));
    }
}

/// Burp's Ctrl+Shift+L and Ctrl+Shift+O open the Logger and Organizer tabs.
#[test]
fn logger_and_organizer_tab_hotkeys_switch_tabs() {
    let mut app = crate::App::new(net::Shared::in_memory());
    for (id, tab) in [
        ("switch_to_logger", Tab::Logger),
        ("switch_to_organizer", Tab::Organizer),
    ] {
        run_shortcut(&mut app, crate::shortcuts::index_of(id).unwrap());
        assert!(app.tab == tab, "{id}");
    }
}

/// The assistant hotkeys fill its prompt and open its tab; nothing is sent.
#[test]
fn assistant_hotkeys_open_the_tab_with_the_exchange_as_the_prompt() {
    let idx = |id| crate::shortcuts::index_of(id).unwrap();
    let mut app = crate::App::new(net::Shared::in_memory());
    run_shortcut(&mut app, idx("open_burp_at"));
    assert!(app.tab == Tab::BurpAi && app.ai.input.is_empty());
    app.shared.repeaters.lock()[0].request = "GET /for-ai HTTP/1.1\r\nHost: h\r\n\r\n".into();
    app.tab = Tab::Repeater;
    run_shortcut(&mut app, idx("send_to_burp_at"));
    assert!(app.tab == Tab::BurpAi);
    assert!(
        app.ai.input.contains("GET /for-ai HTTP/1.1"),
        "{}",
        app.ai.input
    );
}

/// AR-09: "Send group" sends a tab's binary body as its bytes, not as the
/// lossy text the editor shows.
#[test]
fn send_group_items_carry_the_bytes_of_a_binary_body() {
    let mut app = crate::App::new(net::Shared::in_memory());
    let raw = b"POST /ar09-group HTTP/1.1\r\nHost: h\r\nContent-Length: 2\r\n\r\n\xff\xfe".to_vec();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let tab = {
        let mut reps = app.shared.repeaters.lock();
        reps[0].request = text.clone();
        reps[0].host = "h".into();
        reps[0].id
    };
    webprobe_core::util::remember_binary_body(&raw);
    app.repeater.capture_body(tab, &text);
    app.repeater
        .groups
        .groups
        .push(webprobe_core::send_group::RepGroup {
            id: 7,
            name: "g".into(),
            colour: 0,
            tabs: vec![tab],
        });
    let items = crate::repeater_groups::group_items(&app, 7);
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].request, raw);
    assert_eq!(items[0].host, "h");
}

/// Ctrl+O and Ctrl+G act on the selected history item outside Repeater.
#[test]
fn organizer_and_assistant_hotkeys_take_the_history_selection() {
    let idx = |id| crate::shortcuts::index_of(id).unwrap();
    let mut app = crate::App::new(net::Shared::in_memory());
    app.shared.history.push(net::HistEntry {
        id: 41,
        method: "GET".into(),
        host: "h".into(),
        port: 80,
        path: "/from-history".into(),
        req_raw: b"GET /from-history HTTP/1.1\r\nHost: h\r\n\r\n"
            .to_vec()
            .into(),
        resp_raw: Some(b"HTTP/1.1 200 OK\r\n\r\nok".to_vec().into()),
        ..Default::default()
    });
    app.tab = Tab::Proxy;
    app.hist.sel = Some(41);
    run_shortcut(&mut app, idx("send_to_organizer"));
    {
        let organizer_slot = app.shared.organizer();
        let org = organizer_slot.lock();
        let items = org.list();
        assert_eq!(items.len(), 1);
        assert!(items[0].request.starts_with("GET /from-history "));
    }
    run_shortcut(&mut app, idx("send_to_burp_at"));
    assert!(app.tab == Tab::BurpAi);
    assert!(
        app.ai.input.contains("GET /from-history HTTP/1.1"),
        "{}",
        app.ai.input
    );
}

/// Log rows that a worker answers for in parts, in any order, end where
/// sorting all of them at once puts them, also among rows with an equal key.
#[test]
fn log_rows_that_come_late_stand_where_a_full_sort_puts_them() {
    let key = |id: &u64, col: usize| match col {
        4 => format!("{}", id % 7),
        _ => format!("{id:020}"),
    };
    for (sort_col, sort_asc) in [
        (usize::MAX, true),
        (0, false),
        (0, true),
        (4, true),
        (4, false),
    ] {
        let st = crate::table::TableState {
            sort_col,
            sort_asc,
            ..crate::table::TableState::sorted()
        };
        let mut all: Vec<u64> = (1..=500).rev().collect();
        crate::table::sort_rows(&mut all, &st, key);
        let mut rows = Vec::new();
        // Every part has ids from all over the log.
        for part in [3, 0, 4, 1, 2] {
            let fresh = (1..=500).filter(|id| id * 13 % 5 == part).collect();
            rows = super::views::merge_log_rows(rows, fresh, &st, key);
        }
        assert_eq!(rows, all, "column {sort_col}, ascending {sort_asc}");
    }
}

/// AR-07 measurement (run by hand: `cargo test --release -p webprobe --bin
/// webprobe history_view_cost -- --ignored --nocapture`).
#[test]
#[ignore = "a measurement, not a check"]
fn history_view_cost_at_50k_rows() {
    let rows: Vec<net::HistRow> = (0..50_000u64)
        .map(|i| net::HistEntry {
            id: i + 1,
            method: "GET".into(),
            host: format!("host{}.example", i % 40),
            port: 443,
            https: true,
            path: format!("/api/v1/items/{}?page={}", i * 7919 % 10007, i % 13),
            status: if i % 9 == 0 { "404" } else { "200" }.into(),
            resp_len: (i * 31 % 90_000) as usize,
            req_raw: b"GET / HTTP/1.1\r\nHost: h\r\n\r\n".to_vec().into(),
            ..Default::default()
        })
        .map(net::HistRow::from)
        .collect();
    let history = history_of(&rows);
    let time = |label: &str, state: &crate::table::TableState| {
        let t = std::time::Instant::now();
        let view = history_view(&history, || false, |_| true, state, None).0;
        println!("{label}: {:?} ({} rows)", t.elapsed(), view.len());
    };
    time(
        "newest first (no sort)",
        &crate::table::TableState::sorted(),
    );
    for (label, col) in [
        ("sort by URL", 3),
        ("sort by Length", 7),
        ("sort by Host", 1),
    ] {
        let mut st = crate::table::TableState::sorted();
        st.sort_col = col;
        st.sort_asc = true;
        time(label, &st);
    }
    // One new row into the table sorted by URL: what a request arriving
    // costs while a column is sorted.
    let mut st = crate::table::TableState::sorted();
    st.sort_col = 3;
    st.sort_asc = true;
    let view = view_of(&rows[..49_999], |_| true, &st, None);
    let shot = history.shot();
    let t = std::time::Instant::now();
    let merged = crate::table::merge_sorted_rows(view, vec![50_000], &st, |id, c| {
        history_sort_key(&shot.row(*id).unwrap(), c, None)
    });
    println!("merge one row, sorted by URL: {:?}", t.elapsed());
    let full = view_of(&rows, |_| true, &st, None);
    assert_eq!(merged, full);
}

/// AR-07: new traffic merged into a sorted history view gives the rows a
/// full rebuild gives, in the same order (ties: newest first).
#[test]
fn new_history_rows_merge_into_a_sorted_view_like_a_rebuild() {
    let rows: Vec<net::HistRow> = (0..300u64)
        .map(|i| net::HistEntry {
            id: i + 1,
            path: format!("/p{}", i * 37 % 11),
            status: if i % 4 == 0 { "404" } else { "200" }.into(),
            resp_len: (i * 13 % 5) as usize,
            ..Default::default()
        })
        .map(net::HistRow::from)
        .collect();
    for (col, asc) in [
        (3, true),
        (3, false),
        (6, true),
        (7, false),
        (0, false),
        (0, true),
    ] {
        let mut st = crate::table::TableState::sorted();
        st.sort_col = col;
        st.sort_asc = asc;
        let history = history_of(&rows[..250]);
        let (mut view, mut at) = history_view(&history, || false, |_| true, &st, None);
        let mut held = 250;
        for upto in [251, 260, 300] {
            history.extend(rows[held..upto].iter().map(|e| net::HistEntry::clone(e)));
            held = upto;
            let fresh = history_new_rows(&history, &mut at, |_| true).expect("rows only came");
            let shot = history.shot();
            view = crate::table::merge_sorted_rows(view, fresh, &st, |id, c| {
                history_sort_key(&shot.row(*id).unwrap(), c, None)
            });
            let full = view_of(&rows[..upto], |_| true, &st, None);
            assert_eq!(view, full, "col {col} asc {asc} at {upto}");
        }
    }
}

/// AR-07 measurement for the Logger view (run by hand with `--ignored
/// --nocapture`): what one frame costs at the default 5,000-row cap.
#[test]
#[ignore = "a measurement, not a check"]
fn logger_view_cost_at_the_row_cap() {
    let mut logger = crate::logger::Logger::new(crate::logger::DEFAULT_CAP);
    for i in 0..crate::logger::DEFAULT_CAP as u64 {
        logger.push(crate::logger::LogEntry {
            ts: i,
            tool: "Proxy".into(),
            method: "GET".into(),
            host: format!("host{}.example", i % 40),
            port: 443,
            https: true,
            path: format!("/api/v1/items/{}?page={}", i * 7919 % 10007, i % 13),
            status: "200".into(),
            mime: "JSON".into(),
            ..Default::default()
        });
    }
    let query = crate::logger::LogQuery::default();
    let frame = |sorted: bool| {
        let t = std::time::Instant::now();
        let mut rows: Vec<crate::logger::LogEntry> =
            logger.filter(&query, &()).into_iter().rev().collect();
        if sorted {
            let mut st = crate::table::TableState::sorted();
            st.sort_col = 5;
            st.sort_asc = true;
            crate::table::sort_rows(&mut rows, &st, |e, _| e.path.clone());
        }
        (t.elapsed(), rows.len())
    };
    println!("unsorted frame: {:?}", frame(false));
    println!("sorted by path frame: {:?}", frame(true));
}

/// #972: Send on a tab with no target opens "Configure target details"
/// prefilled from the Host header and sends nothing; OK sets the target,
/// and editing the Host header afterwards never moves it.
#[test]
fn an_untargeted_send_asks_for_the_target_and_the_host_header_never_moves_it() {
    let mut app = crate::App::new(net::Shared::in_memory());
    app.tab = Tab::Repeater;
    {
        let mut reps = app.shared.repeaters.lock();
        reps[0].host = String::new();
        reps[0].request = "GET / HTTP/1.1\r\nHost: 127.0.0.1:18765\r\n\r\n".into();
    }
    repeater_send(&mut app);
    let draft = app
        .repeater
        .target_dialog
        .clone()
        .expect("the target dialog opens");
    assert_eq!(
        (draft.host.as_str(), draft.port.as_str()),
        ("127.0.0.1", "18765")
    );
    assert!(draft.send_after && !draft.sni_on);
    assert!(
        app.shared.repeaters.lock()[0].host.is_empty(),
        "nothing set before OK"
    );
    assert!(!app.shared.rep.is_busy(), "nothing sent before OK");
    assert_eq!(app.shared.repeaters.lock()[0].result_line, "");
    let sends_before = app.shared.rep.generation();

    // #972 review: OK sends the tab the dialog is for, even when another
    // tab was selected meanwhile.
    let other = crate::repeater_ops::new_tab(
        app.shared.rep.new_tab_id(),
        "",
        80,
        false,
        "GET /other HTTP/1.1\r\nHost: other.test\r\n\r\n".into(),
    );
    app.shared.repeaters.lock().push(other);
    app.repeater.sel = 1;
    assert_eq!(
        crate::ui::repeater::confirm_target_dialog(&mut app),
        Ok(true)
    );
    assert!(
        app.repeater.target_dialog.is_none(),
        "no dialog for the other tab"
    );
    // The send to the closed port can fail and clear `busy` before this
    // line runs, so check that a send began, not that it is still running.
    assert_eq!(
        app.shared.rep.generation(),
        sends_before + 1,
        "OK sent the request"
    );
    let first = app.shared.repeaters.lock()[0].id;
    cancel_repeater_send(&app.shared, first);
    assert!(
        app.shared.repeaters.lock()[1].host.is_empty(),
        "the other tab is untouched"
    );
    let label = crate::ui::repeater::target_label(&app.shared.repeaters.lock()[0]);
    assert_eq!(label, "http://127.0.0.1:18765");

    app.shared.repeaters.lock()[0].request = "GET / HTTP/1.1\r\nHost: evil.example\r\n\r\n".into();
    let reps = app.shared.repeaters.lock();
    let r = &reps[0];
    assert_eq!(
        crate::ui::repeater::target_label(r),
        "http://127.0.0.1:18765"
    );
    assert_eq!(
        crate::repeater_ops::Service::of_tab(&r.host, r.port, r.https),
        Some(crate::repeater_ops::Service::new("127.0.0.1", 18765, false))
    );
}

/// #972: a tab with no target and no Host header shows "Not specified" and
/// the dialog opens empty; the fields are checked before OK.
#[test]
fn the_target_dialog_checks_host_port_and_sni() {
    let mut app = crate::App::new(net::Shared::in_memory());
    {
        let mut reps = app.shared.repeaters.lock();
        reps[0].host = String::new();
        reps[0].request = "GET / HTTP/1.1\r\n\r\n".into();
        assert_eq!(crate::ui::repeater::target_label(&reps[0]), "Not specified");
    }
    crate::ui::repeater::open_target_dialog(&mut app, false);
    let mut d = app.repeater.target_dialog.clone().unwrap();
    assert_eq!(d.target(), Err("Enter the host"));
    d.host = "t.test".into();
    d.port = "0".into();
    assert_eq!(d.target(), Err("Enter a port from 1 to 65535"));
    d.port = "8443".into();
    d.https = true;
    d.sni_on = true;
    d.sni = "bad name".into();
    assert!(d.target().is_err());
    // An empty name sends none.
    d.sni = " ".into();
    assert_eq!(d.target().unwrap().3.as_deref(), Some(net::NO_SERVER_NAME));
    d.sni = "front.test".into();
    assert_eq!(
        d.target(),
        Ok((
            "t.test".to_string(),
            8443,
            true,
            Some("front.test".to_string())
        ))
    );
    app.repeater.target_dialog = Some(d);
    assert_eq!(
        crate::ui::repeater::apply_target_dialog(&mut app),
        Ok(false)
    );
    let id = app.shared.repeaters.lock()[0].id;
    assert_eq!(
        app.repeater.sni.get(&id).map(String::as_str),
        Some("front.test")
    );
    // The override is saved with the project (through the serializer) and
    // comes back on load.
    let data = crate::project_io::project_snapshot(&mut app);
    let json = serde_json::to_string(&data).unwrap();
    assert!(
        json.contains("\"sni\":\"front.test\""),
        "written to the file"
    );
    let mut data: webprobe_core::project::ProjectData = serde_json::from_str(&json).unwrap();
    let mut other = crate::App::new(net::Shared::in_memory());
    crate::project_io::apply_project(&mut other, &data, true);
    let id2 = other.shared.repeaters.lock()[0].id;
    assert_eq!(
        other.repeater.sni.get(&id2).map(String::as_str),
        Some("front.test")
    );
    assert_eq!(other.shared.repeaters.lock()[0].port, 8443);
    // A saved name that is not a valid server name is dropped, not used.
    data.repeaters[0].sni = Some("bad name".into());
    let mut third = crate::App::new(net::Shared::in_memory());
    crate::project_io::apply_project(&mut third, &data, true);
    assert!(third.repeater.sni.is_empty());
}

/// #972 review: Send on a tab with no target changes nothing in it (no
/// Content-Length or line-ending fix) until the target is set.
#[test]
fn an_untargeted_send_edits_nothing() {
    let mut app = crate::App::new(net::Shared::in_memory());
    app.repeater.update_cl = true;
    app.rops.normalize_line_endings = true;
    let req = "POST / HTTP/1.1\nHost: h.test\n\nabc".to_string();
    {
        let mut reps = app.shared.repeaters.lock();
        reps[0].host = String::new();
        reps[0].request = req.clone();
    }
    repeater_send(&mut app);
    assert!(app.repeater.target_dialog.is_some());
    assert_eq!(app.shared.repeaters.lock()[0].request, req);
}

/// #972 review: a tab's Override SNI follows it when duplicated, closed and
/// reopened, and a closed tab leaves no entry behind.
#[test]
fn the_sni_override_follows_the_tab() {
    use crate::repeater_ops::{CloseWhich, TabCommand, apply_tab_command};
    let mut app = crate::App::new(net::Shared::in_memory());
    let first = app.shared.repeaters.lock()[0].id;
    app.repeater.sni.insert(first, "front.test".into());
    let at = apply_tab_command(
        &app.shared,
        &mut app.rops,
        &mut app.repeater.sni,
        0,
        0,
        TabCommand::Duplicate,
    );
    let copy = app.shared.repeaters.lock()[at].id;
    assert_eq!(
        app.repeater.sni.get(&copy).map(String::as_str),
        Some("front.test")
    );
    apply_tab_command(
        &app.shared,
        &mut app.rops,
        &mut app.repeater.sni,
        0,
        0,
        TabCommand::Close(CloseWhich::This),
    );
    assert!(!app.repeater.sni.contains_key(&first), "no stale entry");
    let at = apply_tab_command(
        &app.shared,
        &mut app.rops,
        &mut app.repeater.sni,
        0,
        0,
        TabCommand::Reopen,
    );
    let back = app.shared.repeaters.lock()[at].id;
    assert_ne!(back, first);
    assert_eq!(
        app.repeater.sni.get(&back).map(String::as_str),
        Some("front.test")
    );
}

/// #972: "Send group" refuses a tab with no target (naming it) rather than
/// reading the Host header, and tabs whose SNI overrides differ.
#[test]
fn a_group_send_needs_every_tab_targeted() {
    let mut app = crate::App::new(net::Shared::in_memory());
    let (a, b) = {
        let mut reps = app.shared.repeaters.lock();
        let mut second =
            crate::repeater_ops::new_tab(app.shared.rep.new_tab_id(), "", 80, false, String::new());
        second.name = "second".into();
        reps.push(second);
        reps[0].host = "a.test".into();
        reps[1].host = String::new();
        reps[1].request = "GET / HTTP/1.1\r\nHost: b.test\r\n\r\n".into();
        (reps[0].id, reps[1].id)
    };
    app.repeater
        .groups
        .groups
        .push(webprobe_core::send_group::RepGroup {
            id: 9,
            name: "g".into(),
            colour: 0,
            tabs: vec![a, b],
        });
    let err = crate::repeater_groups::group_sni(&app, 9).unwrap_err();
    assert!(err.contains("\"second\" has no target"), "{err}");
    // #972 review: the sender itself refuses, before editing anything.
    app.repeater.update_cl = true;
    let before = app.shared.repeaters.lock()[1].request.clone();
    crate::repeater_groups::send(&mut app, 9, webprobe_core::send_group::GroupMode::Separate);
    assert!(app.repeater.groups.send.is_none(), "nothing started");
    assert_eq!(app.shared.repeaters.lock()[1].request, before);
    app.shared.repeaters.lock()[1].host = "b.test".into();
    assert_eq!(crate::repeater_groups::group_sni(&app, 9), Ok(None));
    app.repeater.sni.insert(a, "x.test".into());
    assert!(crate::repeater_groups::group_sni(&app, 9).is_err());
    app.repeater.sni.insert(b, "x.test".into());
    assert_eq!(
        crate::repeater_groups::group_sni(&app, 9),
        Ok(Some("x.test".into()))
    );
    // Each item carries the name to its own connection (#972 review).
    let items = crate::repeater_groups::group_items(&app, 9);
    assert!(items.iter().all(|i| i.sni.as_deref() == Some("x.test")));
}

/// #933 slice 1: an Organizer item's Send to entries do what the same
/// entries do in Proxy history, with the item's stored service.
#[test]
fn organizer_send_to_entries_reach_every_tool() {
    let mut app = crate::App::new(net::Shared::in_memory());
    let id = app.shared.organizer().lock().add_with_service(
        "item",
        "",
        "GET /org-933 HTTP/1.1\r\nHost: wrong.example\r\n\r\n",
        "HTTP/1.1 201 Created\r\n\r\norg-body",
        1,
        "lab.local",
        8443,
        true,
    );
    let labels: Vec<&str> = super::views::ORGANIZER_SEND_TO
        .iter()
        .map(|(l, _)| *l)
        .collect();
    assert_eq!(
        labels,
        [
            "Send to Intruder\tCtrl+I",
            "Send to Repeater\tCtrl+R",
            "Send to Sequencer",
            "Send to Organizer\tCtrl+O",
            "Send to Comparer (request)",
            "Send to Comparer (response)",
        ]
    );
    let e = super::views::organizer_entry(&app.shared.organizer().lock().get(id).cloned().unwrap());
    assert_eq!(
        (e.method.as_str(), e.path.as_str(), e.status.as_str()),
        ("GET", "/org-933", "201")
    );
    assert_eq!(
        (e.host.as_str(), e.port, e.https),
        ("lab.local", 8443, true)
    );

    let tabs = app.shared.repeaters.lock().len();
    super::views::organizer_command(&mut app, id, "repeater");
    assert_eq!(app.shared.repeaters.lock().len(), tabs + 1);
    assert!(app.shell.arrivals.contains(&Tab::Repeater));

    super::views::organizer_command(&mut app, id, "intruder");
    assert!(app.shell.arrivals.contains(&Tab::Intruder));

    super::views::organizer_command(&mut app, id, "sequencer");
    assert!(app.shell.arrivals.contains(&Tab::Sequencer));
    assert_eq!(app.sequencer.requests.last().unwrap().path, "/org-933");

    super::views::organizer_command(&mut app, id, "cmp_req");
    assert!(
        app.comparer
            .items
            .last()
            .unwrap()
            .starts_with("GET /org-933")
    );
    super::views::organizer_command(&mut app, id, "cmp_resp");
    assert!(app.comparer.items.last().unwrap().ends_with("org-body"));
    assert!(app.shell.arrivals.contains(&Tab::Comparer));

    super::views::organizer_command(&mut app, id, "organizer");
    let organizer_slot = app.shared.organizer();
    let org = organizer_slot.lock();
    assert_eq!(org.len(), 2);
    assert_eq!(
        org.list()
            .iter()
            .filter(|i| i.request.contains("/org-933"))
            .count(),
        2
    );
}

/// #2105: the mark of a tab an agent made is in the project, by the name the
/// user gave the connection and nothing else of it. Of a file from somebody
/// else only one short line of text is taken.
#[test]
fn the_mark_of_an_agents_tab_survives_save_and_reopen() {
    use net::made_tabs;
    let marks = |app: &crate::App| -> Vec<String> {
        let ids: Vec<u64> = (app.shared.repeaters.lock().iter()).map(|t| t.id).collect();
        let all = made_tabs::all(&app.shared);
        ids.iter()
            .map(|id| all.get(id).map_or("-".into(), |m| format!("by {}", m.name)))
            .collect()
    };
    let mut app = crate::App::new(net::Shared::in_memory());
    {
        let mut tabs = app.shared.repeaters.lock();
        tabs.clear();
        for id in [71, 72, 73] {
            let request = format!("GET /{id} HTTP/1.1\r\n\r\n");
            tabs.push(crate::repeater_groups::new_tab(
                id, "a.test", 80, false, request,
            ));
        }
    }
    for (id, name) in [(72, "Report helper"), (73, "")] {
        let maker = made_tabs::Maker {
            connection: Some("sha256:0f0f".into()),
            name: name.into(),
        };
        made_tabs::mark(&app.shared, id, maker);
    }
    let mut data = crate::project_io::project_snapshot(&mut app);
    for _ in 0..2 {
        let json = serde_json::to_string(&data).unwrap();
        assert!(!json.contains("0f0f"));
        let read = serde_json::from_str(&json).unwrap();
        let mut other = crate::App::new(net::Shared::in_memory());
        crate::project_io::apply_project(&mut other, &read, true);
        assert_eq!(marks(&other), ["-", "by Report helper", "by "]);
        data = crate::project_io::project_snapshot(&mut other);
    }
    data.repeaters[0].made_by = Some("x\n".repeat(5_000));
    let mut other = crate::App::new(net::Shared::in_memory());
    crate::project_io::apply_project(&mut other, &data, true);
    assert_eq!(marks(&other)[0], format!("by {}", "x".repeat(100)));
}

/// #1131: a WebSocket Repeater tab survives a project save and reopen and
/// a close and reopen, still a WebSocket tab with its upgrade request; a
/// closed tab leaves no session behind, and a duplicate gets its own.
#[test]
fn websocket_repeater_tabs_survive_save_and_reopen() {
    use crate::repeater_ops::{CloseWhich, TabCommand, apply_tab_command};
    use webprobe_core::ws_repeater;
    let handshake_of = |shared: &net::Shared, at: usize| {
        let id = shared.repeaters.lock()[at].ws.expect("a WebSocket tab");
        ws_repeater::session_by_id(shared, id)
            .unwrap()
            .handshake
            .lock()
            .clone()
    };
    let mut app = crate::App::new(net::Shared::in_memory());
    let at = crate::repeater_ops::open_ws_tab(&app.shared, "wss://lab.local:8443/chat").unwrap();
    let hs = handshake_of(&app.shared, at);
    assert!(hs.starts_with("GET /chat HTTP/1.1"), "{hs}");

    // Project save and open.
    let data = crate::project_io::project_snapshot(&mut app);
    let json = serde_json::to_string(&data).unwrap();
    let data: webprobe_core::project::ProjectData = serde_json::from_str(&json).unwrap();
    let mut other = crate::App::new(net::Shared::in_memory());
    crate::project_io::apply_project(&mut other, &data, true);
    let back = other
        .shared
        .repeaters
        .lock()
        .iter()
        .position(|t| t.ws.is_some())
        .unwrap();
    assert_eq!(handshake_of(&other.shared, back), hs);
    {
        let t = &other.shared.repeaters.lock()[back];
        assert_eq!(
            (t.host.as_str(), t.port, t.https),
            ("lab.local", 8443, true)
        );
    }

    // Duplicate: a session of its own.
    let dup = apply_tab_command(
        &other.shared,
        &mut other.rops,
        &mut other.repeater.sni,
        back,
        back,
        TabCommand::Duplicate,
    );
    let (a, b) = {
        let reps = other.shared.repeaters.lock();
        (reps[back].ws.unwrap(), reps[dup].ws.unwrap())
    };
    assert_ne!(a, b);

    // Close: the session goes; reopen: a WebSocket tab again.
    let sessions_before = ws_repeater::sessions(&other.shared).len();
    apply_tab_command(
        &other.shared,
        &mut other.rops,
        &mut other.repeater.sni,
        back,
        back,
        TabCommand::Close(CloseWhich::This),
    );
    assert!(
        ws_repeater::session_by_id(&other.shared, a).is_none(),
        "no session left for the closed tab"
    );
    assert_eq!(
        ws_repeater::sessions(&other.shared).len(),
        sessions_before - 1
    );
    let re = apply_tab_command(
        &other.shared,
        &mut other.rops,
        &mut other.repeater.sni,
        0,
        0,
        TabCommand::Reopen,
    );
    assert_eq!(handshake_of(&other.shared, re), hs);
}

/// #933 slice 2: Copy URL and Copy as curl give the Proxy history's text
/// for the item's stored service; Export as CSV writes the item's row.
#[test]
fn organizer_copy_and_export_entries() {
    let app = crate::App::new(net::Shared::in_memory());
    let id = app.shared.organizer().lock().add_with_service(
        "item",
        "",
        "POST /org-copy?x=1 HTTP/1.1\r\nHost: lab.local:8443\r\nContent-Length: 3\r\n\r\na=b",
        "HTTP/1.1 200 OK\r\n\r\n",
        1,
        "lab.local",
        8443,
        true,
    );
    let item = app.shared.organizer().lock().get(id).cloned().unwrap();
    let labels: Vec<&str> = super::views::ORGANIZER_ITEM_ACTIONS
        .iter()
        .map(|(l, _)| *l)
        .collect();
    assert_eq!(
        labels,
        [
            "Add to scope",
            "Delete item",
            "Copy URL",
            "Copy as curl command (bash)",
            "Add notes"
        ]
    );
    assert_eq!(
        super::views::organizer_copy_text(&item, "copy_url").unwrap(),
        "https://lab.local:8443/org-copy?x=1"
    );
    let curl = super::views::organizer_copy_text(&item, "copy_curl").unwrap();
    assert!(curl.starts_with("curl"), "{curl}");
    assert!(
        curl.contains("https://lab.local:8443/org-copy?x=1"),
        "{curl}"
    );
    assert!(curl.contains("POST"), "{curl}");
    let path = std::env::temp_dir().join(format!("wp-org-item-{}.csv", std::process::id()));
    super::views::export_organizer_item(&item, path.to_str().unwrap()).unwrap();
    let csv = std::fs::read_to_string(&path).unwrap();
    assert_eq!(csv.lines().count(), 2, "{csv}");
    assert!(csv.contains("/org-copy"), "{csv}");
    let _ = std::fs::remove_file(path);

    // Slice 3: Add to scope takes the stored service; Delete item removes it.
    let mut app = app;
    let ctx = egui::Context::default();
    super::views::organizer_item_action(&mut app, &ctx, id, "scope");
    {
        let scope = app.shared.scope.lock();
        assert!(scope.in_scope("https://lab.local:8443/anything"));
        // The site on the default port is another one (#1825).
        assert!(!scope.in_scope("https://lab.local/anything"));
    }
    app.org.sel = Some(id);
    super::views::organizer_item_action(&mut app, &ctx, id, "delete");
    assert!(app.shared.organizer().lock().get(id).is_none());
    assert_eq!(app.org.sel, None);
}

/// #1870: what a request was sent to is where the attack goes, whatever its
/// Host header says, and the header stays as it was sent.
#[test]
fn send_to_intruder_keeps_the_destination_and_the_host_header() {
    let to_attack = |app: &crate::App| {
        let intr = &app.intr;
        assert!(
            intr.req.contains("\r\nHost: other.test\r\n")
                || intr.req.contains("\nHost: other.test\n")
        );
        (intr.target.clone(), intr.update_host)
    };
    let entry = |host: &str, port, header: &str| net::HistEntry {
        method: "GET".into(),
        host: host.into(),
        port,
        path: "/x".into(),
        req_raw: format!("GET /x HTTP/1.1\r\nHost: {header}\r\n\r\n")
            .into_bytes()
            .into(),
        ..Default::default()
    };
    let e = entry("127.0.0.1", 8081, "other.test");
    let expected = ("http://127.0.0.1:8081".to_string(), false);

    let mut app = crate::App::new(net::Shared::in_memory());
    // Typed into the still empty tab before: not where this request goes.
    app.intr.target = "http://typed.test".into();
    super::actions::send_entry_to_intruder(&mut app, &e);
    assert_eq!(to_attack(&app), expected);

    super::actions::send_entry_to_repeater(&mut app, &e);
    super::actions::repeater_tab_to_intruder(&mut app);
    assert_eq!(app.intr.active_tab(), 1);
    assert_eq!(to_attack(&app), expected);

    // The usual request: its header follows a target edited later.
    for (e, target) in [
        (entry("lab.local", 80, "lab.local"), "http://lab.local"),
        (
            entry("lab.local", 8080, "LAB.local:8080"),
            "http://lab.local:8080",
        ),
        (entry("::1", 8080, "[::1]:8080"), "http://[::1]:8080"),
    ] {
        super::actions::send_entry_to_intruder(&mut app, &e);
        assert_eq!(
            (app.intr.target.as_str(), app.intr.update_host),
            (target, true)
        );
    }

    // An extension names the target itself.
    for (header, update_host) in [("other.test", false), ("lab.local", true)] {
        app.shared
            .ui_events
            .push(webprobe_core::ext_calls::ToolSend::Intruder {
                request: format!("GET /x HTTP/1.1\r\nHost: {header}\r\n\r\n").into(),
                target: "http://lab.local".into(),
                https: false,
                tab_name: String::new(),
            });
        crate::tools::drain_tool_sends(&mut app);
        assert_eq!(app.intr.target, "http://lab.local");
        assert_eq!(app.intr.update_host, update_host, "{header}");
    }

    // The copied forms name the same place.
    assert_eq!(super::actions::history_url(&e), "http://127.0.0.1:8081/x");
    let curl = super::actions::curl_command_of(&e);
    assert!(curl.contains("$'http://127.0.0.1:8081/x'"), "{curl}");
    assert!(curl.contains("-H $'Host: other.test'"), "{curl}");
    assert!(super::csrf_poc_html(&e).contains("action=\"http://127.0.0.1:8081/x\""));
}

/// #663: Send to Intruder opens a tab per request (the empty first tab is
/// used first); each tab keeps its own request; tabs close, rename and come
/// back with the project; an extension's tab name titles its tab.
#[test]
fn intruder_tabs_keep_their_own_attack() {
    let mut app = crate::App::new(net::Shared::in_memory());
    let entry = |path: &str| net::HistEntry {
        method: "GET".into(),
        host: "lab.local".into(),
        port: 80,
        path: path.into(),
        req_raw: format!("GET {path} HTTP/1.1\r\nHost: lab.local\r\n\r\n")
            .into_bytes()
            .into(),
        ..Default::default()
    };
    super::actions::send_entry_to_intruder(&mut app, &entry("/one"));
    assert_eq!(app.intr.tab_names(), ["1"], "the empty tab is used");
    super::actions::send_entry_to_intruder(&mut app, &entry("/two"));
    assert_eq!(app.intr.tab_names(), ["1", "2"]);
    assert_eq!(app.intr.active_tab(), 1);
    assert!(app.intr.req.contains("/two"));
    app.intr.sets = vec!["a\nb".into()];
    app.intr.switch_tab(0);
    assert!(app.intr.req.contains("/one"));
    assert_eq!(
        app.intr.sets,
        vec![String::new()],
        "tab 1 keeps its own payloads"
    );
    app.intr.switch_tab(1);
    assert_eq!(app.intr.sets, vec!["a\nb".to_string()]);
    app.intr.rename_tab(1, "login");

    // An extension's sendToIntruder(request, "named") opens a tab so titled.
    app.shared
        .ui_events
        .push(webprobe_core::ext_calls::ToolSend::Intruder {
            request: "GET /three HTTP/1.1\r\nHost: lab.local\r\n\r\n".into(),
            target: "http://lab.local".into(),
            https: false,
            tab_name: "named".into(),
        });
    crate::tools::drain_tool_sends(&mut app);
    assert_eq!(app.intr.tab_names(), ["1", "login", "named"]);
    assert!(app.intr.req.contains("/three"));

    // Project save and open: every tab, its name and the one shown.
    app.intr.switch_tab(1);
    let data = crate::project_io::project_snapshot(&mut app);
    let json = serde_json::to_string(&data).unwrap();
    let data: webprobe_core::project::ProjectData = serde_json::from_str(&json).unwrap();
    let mut other = crate::App::new(net::Shared::in_memory());
    crate::project_io::apply_project(&mut other, &data, true);
    assert_eq!(other.intr.tab_names(), ["1", "login", "named"]);
    assert_eq!(other.intr.active_tab(), 1);
    assert!(other.intr.req.contains("/two"));
    assert_eq!(other.intr.sets, vec!["a\nb".to_string()]);
    other.intr.switch_tab(2);
    assert!(other.intr.req.contains("/three"));
    assert_eq!(other.intr.target, "http://lab.local");

    // Close: the neighbour shows; the last tab stays, empty.
    other.intr.close_tab(2);
    assert_eq!(other.intr.tab_names(), ["1", "login"]);
    assert!(other.intr.req.contains("/two"));
    other.intr.close_tab(0);
    other.intr.close_tab(0);
    assert_eq!(other.intr.tab_names().len(), 1);
    assert!(other.intr.req.is_empty());
}

/// #933 slices 4 and 5: the Organizer item menu scans the item's message
/// and opens it in WebProbe's browser from the stored item.
#[test]
fn organizer_scan_and_browser_entries() {
    webprobe_active_checks::register();
    webprobe_passive_checks::register();
    let mut app = crate::App::new(net::Shared::in_memory());
    let id = app.shared.organizer().lock().add_with_service(
        "item",
        "",
        "GET /org-scan HTTP/1.1\r\nHost: lab.local\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        1,
        "lab.local",
        80,
        false,
    );
    let labels = |t: &[(&str, &str)]| t.iter().map(|(l, _)| l.to_string()).collect::<Vec<_>>();
    assert_eq!(
        labels(super::views::ORGANIZER_SCAN),
        [
            "Passive scan selected message",
            "Active scan selected message"
        ]
    );
    assert_eq!(
        labels(super::views::ORGANIZER_BROWSER),
        ["Open response in browser"]
    );
    assert_eq!(
        labels(super::views::ORGANIZER_REQUEST_IN_BROWSER),
        ["In original session", "In current session"]
    );
    let ctx = egui::Context::default();
    super::views::organizer_item_action(&mut app, &ctx, id, "req_browser_original");
    let (_, original) = app.hist.browser_url.clone().expect("a browser URL");
    super::views::organizer_item_action(&mut app, &ctx, id, "req_browser");
    let (_, url) = app.hist.browser_url.clone().expect("a browser URL");
    assert_ne!(url, original);
    let path = url.trim_start_matches("http://webprobe");
    let page = net::browser_link_response(&app.shared, path).expect("the proxy answers it");
    assert!(
        String::from_utf8_lossy(&page).contains("Location: http://lab.local/org-scan"),
        "{}",
        String::from_utf8_lossy(&page)
    );
    super::views::organizer_item_action(&mut app, &ctx, id, "show_browser");
    let (_, url) = app.hist.browser_url.clone().expect("a browser URL");
    let path = url.trim_start_matches("http://webprobe");
    let page = net::browser_link_response(&app.shared, path).expect("the stored response");
    assert!(page.starts_with(b"HTTP/1.1 200 OK\r\n"));
    // The passive scan runs on the stored item without sending anything.
    super::views::organizer_item_action(&mut app, &ctx, id, "passive");
}

/// #1329: the live crawl card's Summary renders Burp's panels: "Items added
/// to site map" lists the responses the crawl processed, beside the Task
/// cards; a row the crawl never processed is not a crawl item.
#[test]
fn the_crawl_summary_lists_the_crawls_own_items() {
    let mut app = crate::App::new(webprobe_core::net::Shared::in_memory());
    app.dash.task = crate::dash_view::DashCard::Crawl;
    let crawled = net::HistEntry {
        id: 5,
        method: "GET".into(),
        host: "127.0.0.1".into(),
        port: 80,
        path: "/rand".into(),
        status: "200".into(),
        req_raw: b"GET /rand HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
            .to_vec()
            .into(),
        resp_raw: Some(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<a href=\"/f\">x</a>"
                .to_vec()
                .into(),
        ),
        ..Default::default()
    };
    app.shared.push_history(crawled);
    let not_crawled = net::HistEntry {
        id: 6,
        method: "GET".into(),
        host: "other.test".into(),
        port: 80,
        path: "/not-crawled".into(),
        status: "200".into(),
        resp_raw: Some(b"HTTP/1.1 200 OK\r\n\r\n".to_vec().into()),
        ..Default::default()
    };
    app.shared.push_history(not_crawled);
    // #1329 r3: the record is written through the engine's gated path,
    // not poked directly.
    app.shared.crawl.note_processed(5);
    // #1324 C/D: two responses to one URL, as the engine counts them.
    for _ in 0..2 {
        app.shared
            .crawl
            .progress
            .lock()
            .note_response("http://127.0.0.1/rand");
    }
    let ctx = egui::Context::default();
    let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(1440.0, 900.0));
    let mut texts: Vec<String> = Vec::new();
    for _ in 0..3 {
        let raw = egui::RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        };
        let out = ctx.run_ui(raw, |ui| target::dashboard(&mut app, ui));
        texts = out
            .shapes
            .iter()
            .filter_map(|cs| match &cs.shape {
                egui::epaint::Shape::Text(t) => Some(t.galley.text().to_string()),
                _ => None,
            })
            .collect();
        out.drop_without_applying_deltas();
    }
    let joined = texts.join("\n");
    for want in [
        "Items added to site map",
        "View site map",
        "Task configuration",
        "Task progress",
        "Task log",
        "127.0.0.1",
        "/rand",
        "HTML",
        "Site map items added:",
        "Responses processed:",
        "Responses queued:",
        "> Adding response http://127.0.0.1/rand to site map",
    ] {
        assert!(joined.contains(want), "missing {want:?}");
    }
    // #1324 C: the crawl's own counters, not the audit's.
    let at = |label: &str| texts.iter().position(|t| t == label).expect(label);
    assert_eq!(texts[at("Site map items added:") + 1], "1");
    assert_eq!(texts[at("Responses processed:") + 1], "2");
    assert!(!joined.contains("Audit items pending:"));
    assert!(
        !joined.contains("other.test"),
        "a response the crawl never processed is not a crawl item"
    );
    // Burp's one sub-tab: the tab bar paints only "Summary". Match whole
    // galleys: the interim Task progress card still shows audit counters
    // ("Audit items pending:", disclosed in #1329 for the stacked
    // follow-up), a line that contains the tab's words.
    for tab in ["Audit items", "Issues", "Event log", "Logger", "Audit log"] {
        assert!(
            !texts.iter().any(|t| t == tab),
            "the crawl card has Burp's one sub-tab: no {tab:?} tab"
        );
    }
    assert!(
        texts.iter().any(|t| t == "Summary"),
        "the Summary tab shows"
    );
}

/// #1324 item E: the Dashboard's Audit log tab lists the selected card's
/// issue events, and not another card's.
#[test]
fn the_audit_log_tab_lists_the_cards_issue_events() {
    let mut app = App::new(net::Shared::in_memory());
    app.tab = Tab::Dashboard;
    app.dash.task = crate::dash_view::DashCard::Audit;
    app.dash.sub = 5;
    let mk = |name: &str, path: &str| crate::scan::ScanIssue {
        name: name.into(),
        host: "x.test".into(),
        path: path.into(),
        sev: "high".into(),
        confidence: "Certain".into(),
        ..Default::default()
    };
    crate::scan::audit_log_note_found(&app.shared, &[mk("SQL injection", "/login")], None);
    crate::scan::audit_log_note_found(&app.shared, &[mk("Another task issue", "/other")], Some(7));
    let ctx = egui::Context::default();
    let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(1440.0, 900.0));
    let mut texts: Vec<String> = Vec::new();
    for _ in 0..3 {
        let raw = egui::RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        };
        let out = ctx.run_ui(raw, |ui| target::dashboard(&mut app, ui));
        texts.clear();
        for cs in &out.shapes {
            if let egui::epaint::Shape::Text(t) = &cs.shape {
                texts.push(t.galley.text().to_string());
            }
        }
        out.drop_without_applying_deltas();
    }
    // Whole-galley matches only: substring checks collide with other labels.
    let has = |s: &str| texts.iter().any(|t| t == s);
    assert!(has("SQL injection"), "the found issue is listed: {texts:?}");
    assert!(has("/login"));
    assert!(has("Issue found"));
    assert!(has("High"));
    assert!(has("Certain"));
    assert!(
        !has("Another task issue"),
        "another card's issue is not listed"
    );
    assert!(!has("Nothing logged yet."));
    assert!(has("Comment"), "Burp's Comment column");
}

/// #1336 item 2: the Audit log tab filters by severity and by its search
/// box, and a selected row shows its issue's advisory below the table.
#[test]
fn the_audit_log_filters_and_shows_the_selected_rows_issue() {
    let mut app = App::new(net::Shared::in_memory());
    app.tab = Tab::Dashboard;
    app.dash.task = crate::dash_view::DashCard::Audit;
    app.dash.sub = 5;
    let mk = |id: u64, name: &str, sev: &str| crate::scan::ScanIssue {
        id,
        name: name.into(),
        host: "x.test".into(),
        path: "/p".into(),
        sev: sev.into(),
        confidence: "Certain".into(),
        detail: "<p>Advisory words for the selected issue.</p>".into(),
        ..Default::default()
    };
    let mut issues = vec![
        mk(11, "SQL injection", "high"),
        mk(12, "Email addresses disclosed", "info"),
    ];
    issues[0].insertion_point = "q parameter".into();
    app.shared.issues.lock().extend(issues.clone());
    crate::scan::audit_log_note_found(&app.shared, &issues, None);
    let ctx = egui::Context::default();
    let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(1440.0, 900.0));
    let render = |app: &mut App| {
        let mut texts: Vec<String> = Vec::new();
        for _ in 0..3 {
            let raw = egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            };
            let out = ctx.run_ui(raw, |ui| target::dashboard(app, ui));
            texts = out
                .shapes
                .iter()
                .filter_map(|cs| match &cs.shape {
                    egui::epaint::Shape::Text(t) => Some(t.galley.text().to_string()),
                    _ => None,
                })
                .collect();
            out.drop_without_applying_deltas();
        }
        texts
    };
    let has = |t: &[String], s: &str| t.iter().any(|x| x == s);
    let t = render(&mut app);
    assert!(
        has(&t, "SQL injection") && has(&t, "Email addresses disclosed"),
        "{t:?}"
    );
    // #1411: the Insertion point column.
    assert!(
        has(&t, "Insertion point") && has(&t, "q parameter"),
        "{t:?}"
    );
    // Information switched off: only the High row.
    app.dash.audit_sev[3] = false;
    let t = render(&mut app);
    assert!(has(&t, "SQL injection"));
    assert!(!has(&t, "Email addresses disclosed"));
    app.dash.audit_sev[3] = true;
    // The search box.
    app.dash.audit_table.filter = "email".into();
    let t = render(&mut app);
    assert!(!has(&t, "SQL injection"));
    assert!(has(&t, "Email addresses disclosed"));
    app.dash.audit_table.filter.clear();
    // A selected row shows its issue's advisory.
    app.dash.audit_sel = Some(1);
    let t = render(&mut app);
    assert!(
        t.iter()
            .any(|x| x.contains("Advisory words for the selected issue.")),
        "{t:?}"
    );
    // A row whose issue was deleted says so.
    app.shared.issues.lock().retain(|i| i.id != 11);
    let t = render(&mut app);
    assert!(
        has(&t, "This issue is no longer in the Issues list."),
        "{t:?}"
    );
}

/// #1336 items 1 and 2: a Dashboard card's Event log shows its own events
/// with Type and Source, filters by type and search, and shows the selected
/// event; the status bar's Event log window shows every event.
#[test]
fn the_event_log_is_scoped_typed_filtered_and_shows_the_selected_event() {
    let mut app = App::new(net::Shared::in_memory());
    app.tab = Tab::Dashboard;
    app.dash.task = crate::dash_view::DashCard::Audit;
    app.dash.sub = 3;
    app.shared.log("Proxy listener started on 127.0.0.1:1");
    app.shared.log("Host probe incomplete: no valid response");
    app.shared.log_for_task(5, "Task 5 ended: 0 issue(s)");
    app.shared
        .log("Scan configuration: Scanner note for the live audit");
    let ctx = egui::Context::default();
    let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(1440.0, 900.0));
    let texts = |out: &egui::FullOutput| -> Vec<String> {
        out.shapes
            .iter()
            .filter_map(|cs| match &cs.shape {
                egui::epaint::Shape::Text(t) => Some(t.galley.text().to_string()),
                _ => None,
            })
            .collect()
    };
    let render = |app: &mut App| {
        let mut t: Vec<String> = Vec::new();
        for _ in 0..3 {
            let raw = egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            };
            let out = ctx.run_ui(raw, |ui| target::dashboard(app, ui));
            t = texts(&out);
            out.drop_without_applying_deltas();
        }
        t
    };
    let has = |t: &[String], s: &str| t.iter().any(|x| x.contains(s));
    let t = render(&mut app);
    assert!(has(&t, "Host probe incomplete"), "{t:?}");
    assert!(has(&t, "Scanner note for the live audit"), "{t:?}");
    assert!(has(&t, "Scanner") && has(&t, "Error"), "{t:?}");
    // Not this card's: the proxy's and another task's.
    assert!(!has(&t, "Proxy listener started"), "{t:?}");
    assert!(!has(&t, "Task 5 ended"), "{t:?}");
    // Error switched off.
    app.dash.events.types[crate::net::EventType::Error.index()] = false;
    let t = render(&mut app);
    assert!(!has(&t, "Host probe incomplete"));
    assert!(has(&t, "Scanner note for the live audit"));
    app.dash.events.types = [true; 4];
    // The search box.
    app.dash.events.table.filter = "probe".into();
    let t = render(&mut app);
    assert!(has(&t, "Host probe incomplete"));
    assert!(!has(&t, "Scanner note for the live audit"));
    app.dash.events.table.filter.clear();
    // The selected event's detail.
    let n = crate::net::event_log_rows(&app.shared)
        .iter()
        .find(|e| e.message.contains("Host probe"))
        .unwrap()
        .n;
    app.dash.events.sel = Some(n);
    let t = render(&mut app);
    assert!(has(&t, "·  Error  ·  Scanner"), "{t:?}");
    // The window: every event.
    app.shell.event_log_open = true;
    let mut t = Vec::new();
    for _ in 0..3 {
        let raw = egui::RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        };
        let out = ctx.run_ui(raw, |ui| super::event_log_window(&mut app, ui.ctx()));
        t = texts(&out);
        out.drop_without_applying_deltas();
    }
    for s in [
        "Proxy listener started",
        "Task 5 ended",
        "Host probe incomplete",
        "Scanner note for the live audit",
    ] {
        assert!(has(&t, s), "{s}: {t:?}");
    }
}

/// #1336 item 4: a row's comment shows in its Comment cell, and the Add
/// comment dialog stores what is typed.
#[test]
fn an_audit_log_comment_shows_and_the_dialog_stores_it() {
    let mut app = App::new(net::Shared::in_memory());
    app.tab = Tab::Dashboard;
    app.dash.task = crate::dash_view::DashCard::Audit;
    app.dash.sub = 5;
    let issue = crate::scan::ScanIssue {
        name: "SQL injection".into(),
        host: "x.test".into(),
        path: "/login".into(),
        sev: "high".into(),
        confidence: "Certain".into(),
        ..Default::default()
    };
    crate::scan::audit_log_note_found(&app.shared, &[issue.clone(), issue], None);
    assert!(crate::scan::audit_log_set_comment(
        &app.shared,
        1,
        "confirmed by hand"
    ));
    // The dialog is open on row 2 with text typed; its OK button stores it.
    app.dash.audit_comment = Some((2, "false positive?".into()));
    let ctx = egui::Context::default();
    let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(1440.0, 900.0));
    let render = |app: &mut App, events: Vec<egui::Event>| {
        let raw = egui::RawInput {
            screen_rect: Some(screen),
            events,
            ..Default::default()
        };
        let out = ctx.run_ui(raw, |ui| target::dashboard(app, ui));
        let mut texts = Vec::new();
        let mut ok = None;
        for cs in &out.shapes {
            if let egui::epaint::Shape::Text(t) = &cs.shape {
                let s = t.galley.text().to_string();
                if s == "OK" {
                    ok = Some(t.pos + t.galley.rect.center().to_vec2());
                }
                texts.push(s);
            }
        }
        out.drop_without_applying_deltas();
        (texts, ok)
    };
    let mut ok = None;
    let mut texts = Vec::new();
    for _ in 0..3 {
        (texts, ok) = render(&mut app, Vec::new());
    }
    assert!(texts.iter().any(|t| t == "confirmed by hand"), "{texts:?}");
    assert!(
        texts.iter().any(|t| t == "Add comment"),
        "the dialog is open"
    );
    let at = ok.expect("the dialog's OK button");
    render(
        &mut app,
        vec![
            egui::Event::PointerMoved(at),
            egui::Event::PointerButton {
                pos: at,
                button: egui::PointerButton::Primary,
                pressed: true,
                modifiers: Default::default(),
            },
        ],
    );
    render(
        &mut app,
        vec![egui::Event::PointerButton {
            pos: at,
            button: egui::PointerButton::Primary,
            pressed: false,
            modifiers: Default::default(),
        }],
    );
    let rows = crate::scan::audit_log_rows(&app.shared);
    assert_eq!(rows[1].comment, "false positive?");
    assert!(app.dash.audit_comment.is_none(), "OK closes the dialog");
}

/// #1333 render smoke tests for the "Record an issue" dialogs.
#[cfg(test)]
mod manual_issue_ui_tests {
    use crate::App;
    use crate::net;
    use crate::scan;
    use eframe::egui;

    fn render_dialog_texts(app: &mut App) -> Vec<String> {
        let ctx = egui::Context::default();
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(1024.0, 768.0));
        let mut texts: Vec<String> = Vec::new();
        for _ in 0..3 {
            let raw = egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            };
            let out = ctx.run_ui(raw, |ui| crate::manual_issue_ui::windows(app, ui.ctx()));
            texts.clear();
            for cs in &out.shapes {
                if let egui::epaint::Shape::Text(t) = &cs.shape {
                    texts.push(t.galley.text().to_string());
                }
            }
            out.drop_without_applying_deltas();
        }
        texts
    }

    fn req(path: &str) -> Vec<u8> {
        format!("GET {path} HTTP/1.1\r\nHost: x.test\r\n\r\n").into_bytes()
    }

    fn refs_of(owned: &[(Vec<u8>, Option<Vec<u8>>)]) -> Vec<(&[u8], Option<&[u8]>)> {
        owned
            .iter()
            .map(|(q, s)| (q.as_slice(), s.as_deref()))
            .collect()
    }

    /// A multi-row create tells how many messages it will attach.
    #[test]
    fn the_create_dialog_shows_the_attach_count_for_a_multi_row_selection() {
        let mut app = App::new(net::Shared::in_memory());
        let resp = b"HTTP/1.1 200 OK\r\n\r\na".to_vec();
        let owned: Vec<(Vec<u8>, Option<Vec<u8>>)> = vec![
            (req("/a"), Some(resp.clone())),
            (req("/b"), Some(resp.clone())),
            (req("/c"), None),
        ];
        assert!(app.eng.manual_issue.open_multi(
            crate::manual_issue_ui::Pick::Create,
            "x.test",
            443,
            true,
            &refs_of(&owned),
        ));
        let texts = render_dialog_texts(&mut app);
        assert!(
            texts.iter().any(|t| t.contains("3 requests and responses")),
            "the attach count is shown: {texts:?}"
        );
        assert!(
            texts.iter().any(|t| t == "Create an issue"),
            "the dialog is open: {texts:?}"
        );
    }

    /// The Add dialog's search box filters the manual issues table.
    #[test]
    fn the_add_dialog_search_box_filters_the_manual_issues() {
        let mut app = App::new(net::Shared::in_memory());
        let resp = b"HTTP/1.1 200 OK\r\n\r\na".to_vec();
        let mut f = scan::ManualIssueForm::for_message("x.test", 443, true, &req("/a"));
        f.name = "Alpha login".into();
        let a = scan::mk_manual_issue(&f, &req("/a"), Some(resp.as_slice())).unwrap();
        f.name = "Beta logout".into();
        let b = scan::mk_manual_issue(&f, &req("/b"), Some(resp.as_slice())).unwrap();
        scan::add_issues(&app.shared, vec![a, b]);
        let owned: Vec<(Vec<u8>, Option<Vec<u8>>)> = vec![(req("/c"), Some(resp))];
        assert!(app.eng.manual_issue.open_multi(
            crate::manual_issue_ui::Pick::AddTo,
            "x.test",
            443,
            true,
            &refs_of(&owned),
        ));
        let texts = render_dialog_texts(&mut app);
        assert!(
            texts.iter().any(|t| t.contains("Alpha login")),
            "both issues are listed unfiltered: {texts:?}"
        );
        assert!(texts.iter().any(|t| t.contains("Beta logout")));
        app.eng.manual_issue.set_add_filter("alpha");
        let texts = render_dialog_texts(&mut app);
        assert!(
            texts.iter().any(|t| t.contains("Alpha login")),
            "the match is still listed: {texts:?}"
        );
        assert!(
            !texts.iter().any(|t| t.contains("Beta logout")),
            "the non-match is filtered out: {texts:?}"
        );
        app.eng.manual_issue.set_add_filter("zzz");
        let texts = render_dialog_texts(&mut app);
        assert!(
            texts
                .iter()
                .any(|t| t.contains("No manual issue matches the search.")),
            "the filtered empty state: {texts:?}"
        );
    }

    /// A search that hides the selected issue drops the selection, so Add
    /// cannot attach to an issue the user cannot see.
    #[test]
    fn the_add_dialog_search_drops_a_hidden_selection() {
        let mut app = App::new(net::Shared::in_memory());
        let resp = b"HTTP/1.1 200 OK\r\n\r\na".to_vec();
        let mut f = scan::ManualIssueForm::for_message("x.test", 443, true, &req("/a"));
        f.name = "Alpha login".into();
        let a = scan::mk_manual_issue(&f, &req("/a"), Some(resp.as_slice())).unwrap();
        scan::add_issues(&app.shared, vec![a]);
        let alpha = app
            .shared
            .issues
            .lock()
            .iter()
            .find(|i| i.name == "Alpha login")
            .map(|i| i.id)
            .expect("the issue was added");
        let owned: Vec<(Vec<u8>, Option<Vec<u8>>)> = vec![(req("/c"), Some(resp))];
        assert!(app.eng.manual_issue.open_multi(
            crate::manual_issue_ui::Pick::AddTo,
            "x.test",
            443,
            true,
            &refs_of(&owned),
        ));
        // Select the issue, then filter it out of the table.
        app.eng.manual_issue.set_add_selection(Some(alpha));
        app.eng.manual_issue.set_add_filter("zzz");
        let _ = render_dialog_texts(&mut app);
        assert!(
            app.eng.manual_issue.add_selection().is_none(),
            "a hidden selection is dropped"
        );
    }

    /// Every item becomes a dialog message, response or not (#1338 review):
    /// 3 items, one without a response, as "Record an issue" maps them.
    #[test]
    fn the_multi_row_issue_create_maps_every_selected_row() {
        let mut app = App::new(net::Shared::in_memory());
        let resp = b"HTTP/1.1 200 OK\r\n\r\na".to_vec();
        let mk = |id: u64, path: &str, resp: Option<&[u8]>| net::HistEntry {
            id,
            host: "x.test".into(),
            port: 443,
            https: true,
            req_raw: req(path).into(),
            resp_raw: resp.map(|r| r.to_vec().into()),
            ..Default::default()
        };
        let entries = [
            mk(1, "/a", Some(&resp)),
            mk(2, "/b", None),
            mk(3, "/c", Some(&resp)),
        ];
        let messages = super::super::history::dialog_messages(&entries);
        assert_eq!(messages.len(), 3);
        assert!(messages[0].1.is_some() && messages[2].1.is_some());
        assert!(
            messages[1].1.is_none(),
            "the row without a response maps to None"
        );
        // The dialog opens on those messages with the first row's prefill.
        let refs = refs_of(&messages);
        assert!(app.eng.manual_issue.open_multi(
            crate::manual_issue_ui::Pick::Create,
            "x.test",
            443,
            true,
            &refs,
        ));
        let d = app
            .eng
            .manual_issue
            .create
            .as_ref()
            .expect("the dialog opens");
        assert_eq!(d.messages.len(), 3, "every row is attached as evidence");
        assert!(d.messages[1].response.is_none());
        assert!(d.messages[0].response.is_some() && d.messages[2].response.is_some());
    }
}

/// Render smoke tests for the site map's Bambda bar and the Proxy
/// miscellaneous switches.
#[cfg(test)]
mod site_map_bambda_and_misc_ui_tests {
    use crate::App;
    use crate::net;
    use eframe::egui;

    fn painted(app: &mut App, show: impl Fn(&mut App, &mut egui::Ui)) -> Vec<String> {
        let ctx = egui::Context::default();
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(1440.0, 2400.0));
        let mut texts: Vec<String> = Vec::new();
        for _ in 0..3 {
            let raw = egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            };
            let out = ctx.run_ui(raw, |ui| {
                egui::CentralPanel::default().show(ui, |ui| show(app, ui));
            });
            texts.clear();
            for cs in &out.shapes {
                if let egui::epaint::Shape::Text(t) = &cs.shape {
                    texts.push(t.galley.text().to_string());
                }
            }
            out.drop_without_applying_deltas();
        }
        texts
    }

    /// The site map has a Bambda bar with a filter picker and no column
    /// picker (Burp's site map has no custom column).
    #[test]
    fn the_site_map_has_a_bambda_filter_bar_without_a_column() {
        let mut app = App::new(net::Shared::in_memory());
        app.shared.history.push(net::HistEntry {
            id: 1,
            method: "GET".into(),
            host: "h".into(),
            port: 80,
            path: "/a".into(),
            req_raw: b"GET /a HTTP/1.1\r\nHost: h\r\n\r\n".to_vec().into(),
            resp_raw: Some(b"HTTP/1.1 200 OK\r\n\r\nok".to_vec().into()),
            ..Default::default()
        });
        let texts = painted(&mut app, crate::ui::target::target);
        assert!(texts.iter().any(|t| t == "Bambda (Site map):"), "{texts:?}");
        assert!(texts.iter().any(|t| t == "Filter: none"), "{texts:?}");
        assert!(!texts.iter().any(|t| t == "Column: none"), "{texts:?}");
    }

    /// Every Proxy miscellaneous switch is painted.
    #[test]
    fn the_proxy_miscellaneous_switches_are_painted() {
        let mut app = App::new(net::Shared::in_memory());
        let texts = painted(
            &mut app,
            crate::proxy_settings::response_rules_and_pass_through,
        );
        for label in [
            "Use HTTP/1.0 in requests to server",
            "Use HTTP/1.0 in responses to client",
            "Set response header \"Connection: close\"",
            "Use HTTP/1 keep-alive",
        ] {
            assert!(texts.iter().any(|t| t == label), "{label}: {texts:?}");
        }
    }
}

/// The customization settings list the tool tabs by name; the list must
/// match the tab row's.
#[test]
fn ui_prefs_tab_names_match_the_tab_row() {
    assert_eq!(super::tab_names(), crate::ui_prefs::TAB_NAMES.to_vec());
}

/// Every section of the Customize list paints, the new ones included.
#[test]
fn the_customize_list_paints_every_section() {
    let ctx = egui::Context::default();
    let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(1200.0, 9000.0));
    let mut texts: Vec<String> = Vec::new();
    for _ in 0..2 {
        let raw = egui::RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        };
        let out = ctx.run_ui(raw, |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                crate::ui_prefs_ui::settings_ui(ui, &crate::ui_prefs::TAB_NAMES);
            });
        });
        texts.clear();
        for cs in &out.shapes {
            if let egui::epaint::Shape::Text(t) = &cs.shape {
                texts.push(t.galley.text().to_string());
            }
        }
        out.drop_without_applying_deltas();
    }
    for want in [
        "Links",
        "Issue severity colours",
        "Message syntax colours",
        "Corner radius",
        "Tooltip delay",
        "Selected tab underline",
        "Tool bar",
        "Hide the status bar",
        "More colours",
        "Controls",
        "Text sizes",
        "New message editors",
        "Tool tab row",
        "Window",
        "Notifications",
        "Tables",
        "Hand pointer over buttons and links",
        "Clock",
        "Reset all customizations",
    ] {
        assert!(texts.iter().any(|t| t == want), "{want} painted: {texts:?}");
    }
}

/// #1668: a raised toast is painted.
#[cfg(test)]
mod toast_paint_tests {
    use super::*;
    use eframe::egui;

    fn painted_text(shapes: &[egui::epaint::ClippedShape]) -> String {
        fn walk(s: &egui::Shape, out: &mut String) {
            match s {
                egui::Shape::Text(t) => {
                    out.push_str(t.galley.text());
                    out.push('\n');
                }
                egui::Shape::Vec(v) => v.iter().for_each(|s| walk(s, out)),
                _ => {}
            }
        }
        let mut out = String::new();
        for s in shapes {
            walk(&s.shape, &mut out);
        }
        out
    }

    #[test]
    fn a_raised_toast_is_painted_over_the_app() {
        let mut app = App::new(net::Shared::in_memory());
        let ctx = egui::Context::default();
        crate::theme::apply_current(&ctx);
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(1440.0, 900.0));
        app.shell
            .toasts
            .push(crate::feedback::Level::Success, "Sent to Organizer");
        let mut text = String::new();
        for _ in 0..3 {
            let raw = egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            };
            let out = ctx.run_ui(raw, |ui| {
                show(&mut app, ui);
                app.shell.toasts.show(ui.ctx());
            });
            text = painted_text(&out.shapes);
            out.drop_without_applying_deltas();
        }
        assert!(text.contains("Sent to Organizer"), "toast not painted");
    }
}

/// #1704: display helpers.
#[cfg(test)]
mod display_defect_tests {
    #[test]
    fn the_logger_mime_cell_is_a_short_label() {
        use crate::ui::views::logger_mime_label as label;
        assert_eq!(label("application/json; charset=utf-8"), "JSON");
        assert_eq!(label("text/html"), "HTML");
        // As in HTTP history, any other application type reads "app".
        assert_eq!(label("application/x-made-up; v=1"), "app");
        // A type with no label loses only its parameters.
        assert_eq!(label("weird/thing; v=1"), "weird/thing");
        assert_eq!(label(""), "");
    }

    #[test]
    fn byte_sizes_read_with_units() {
        use crate::feedback::byte_size;
        assert_eq!(byte_size(0), "0 bytes");
        assert_eq!(byte_size(1), "1 byte");
        assert_eq!(byte_size(1023), "1023 bytes");
        assert_eq!(byte_size(1_048_576), "1.0 MB");
        assert_eq!(byte_size(3_266_822), "3.1 MB");
    }
}

/// #1700: clear-all buttons ask first, and a history delete can be undone.
#[cfg(test)]
mod confirm_and_undo_tests {
    use super::*;
    use eframe::egui;

    /// Where each painted text starts.
    fn painted(shapes: &[egui::epaint::ClippedShape]) -> Vec<(String, egui::Pos2)> {
        fn walk(s: &egui::Shape, out: &mut Vec<(String, egui::Pos2)>) {
            match s {
                egui::Shape::Text(t) => out.push((t.galley.text().to_string(), t.pos)),
                egui::Shape::Vec(v) => v.iter().for_each(|s| walk(s, out)),
                _ => {}
            }
        }
        let mut out = Vec::new();
        for s in shapes {
            walk(&s.shape, &mut out);
        }
        out
    }

    /// One frame of the Clear issues button; returns what was painted.
    fn frame(
        ctx: &egui::Context,
        app: &mut App,
        events: Vec<egui::Event>,
    ) -> Vec<(String, egui::Pos2)> {
        let raw = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::pos2(0.0, 0.0),
                egui::vec2(1000.0, 700.0),
            )),
            events,
            ..Default::default()
        };
        let out = ctx.run_ui(raw, |ui| super::scanner::clear_issues_button(app, ui));
        let texts = painted(&out.shapes);
        out.drop_without_applying_deltas();
        texts
    }

    fn click_at(pos: egui::Pos2) -> [Vec<egui::Event>; 2] {
        let button = |pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        [
            vec![egui::Event::PointerMoved(pos), button(true)],
            vec![button(false)],
        ]
    }

    fn key(key: egui::Key) -> Vec<egui::Event> {
        vec![egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        }]
    }

    /// Click the Clear issues button and draw the frames that open the
    /// dialog; returns the last frame's texts.
    fn click_clear_issues(ctx: &egui::Context, app: &mut App) -> Vec<(String, egui::Pos2)> {
        let texts = frame(ctx, app, vec![]);
        let pos = texts
            .iter()
            .find(|(t, _)| t == "Clear issues")
            .map(|(_, p)| *p + egui::vec2(4.0, 4.0))
            .expect("the Clear issues button is painted");
        for events in click_at(pos) {
            frame(ctx, app, events);
        }
        // A window is laid out in its first frame and painted from the next.
        frame(ctx, app, vec![]);
        frame(ctx, app, vec![])
    }

    #[test]
    fn clear_issues_does_nothing_until_confirmed() {
        let mut app = App::new(net::Shared::in_memory());
        let ctx = egui::Context::default();
        crate::theme::apply_current(&ctx);
        let issue = |id: u64| crate::scan::ScanIssue {
            id,
            name: format!("issue {id}"),
            ..Default::default()
        };
        *app.shared.issues.lock() = vec![issue(1), issue(2)];
        let count = |app: &App| app.shared.issues.lock().len();

        // The click opens the question and removes nothing.
        let texts = click_clear_issues(&ctx, &mut app);
        assert_eq!(count(&app), 2, "the click alone clears nothing");
        assert!(
            texts.iter().any(|(t, _)| t == "Remove 2 issues?"),
            "the question names the count: {texts:?}"
        );
        // More frames without an answer: still nothing.
        frame(&ctx, &mut app, vec![]);
        assert_eq!(count(&app), 2);

        // Escape cancels: the issues stay and the dialog is gone.
        frame(&ctx, &mut app, key(egui::Key::Escape));
        let texts = frame(&ctx, &mut app, vec![]);
        assert_eq!(count(&app), 2, "Escape keeps the issues");
        assert!(!texts.iter().any(|(t, _)| t.starts_with("Remove ")));
        // Enter with no dialog open does nothing.
        frame(&ctx, &mut app, key(egui::Key::Enter));
        assert_eq!(count(&app), 2);

        // Asked again with one issue left, the question is singular.
        app.shared.issues.lock().truncate(1);
        let texts = click_clear_issues(&ctx, &mut app);
        assert!(
            texts.iter().any(|(t, _)| t == "Remove 1 issue?"),
            "{texts:?}"
        );
        assert_eq!(count(&app), 1);
        // Enter confirms.
        frame(&ctx, &mut app, key(egui::Key::Enter));
        assert_eq!(count(&app), 0, "Enter clears the issues");
    }

    fn history_ids(app: &App) -> Vec<u64> {
        app.shared
            .history
            .ids(webprobe_core::history::Which::All, |_| true)
    }

    fn app_with_history(n: u64) -> App {
        let app = App::new(net::Shared::in_memory());
        for id in 1..=n {
            app.shared.history.push(net::HistEntry {
                id,
                host: format!("h{id}.test"),
                note: Some(format!("note {id}")),
                ..Default::default()
            });
        }
        app
    }

    #[test]
    fn undo_restores_deleted_history_rows_in_place() {
        let mut app = app_with_history(6);
        let entries: Vec<net::HistEntry> = [2u64, 3, 5]
            .iter()
            .filter_map(|id| app.shared.history.get(*id))
            .collect();
        super::history::bulk_history_command(&mut app, &entries, "delete");
        assert_eq!(history_ids(&app), [1, 4, 6]);
        assert_eq!(app.shell.toasts.len(), 1, "the delete raises one toast");
        // Nothing comes back until Undo is pressed.
        crate::undo::poll(&mut app);
        assert_eq!(history_ids(&app), [1, 4, 6]);
        // Traffic recorded meanwhile stays after the restored rows.
        app.shared.history.push(net::HistEntry {
            id: 7,
            ..Default::default()
        });

        assert!(app.shell.toasts.press_action(crate::undo::UNDO_DELETE));
        crate::undo::poll(&mut app);
        assert_eq!(history_ids(&app), [1, 2, 3, 4, 5, 6, 7]);
        let back = app.shared.history.get(3).expect("row 3 is back");
        assert_eq!(back.host, "h3.test");
        assert_eq!(back.note.as_deref(), Some("note 3"));
        // The Undo is spent: its toast is gone and a second poll adds nothing.
        assert!(!app.shell.toasts.press_action(crate::undo::UNDO_DELETE));
        crate::undo::poll(&mut app);
        assert_eq!(history_ids(&app), [1, 2, 3, 4, 5, 6, 7]);
    }

    #[test]
    fn the_delete_toast_offers_undo_and_an_expired_one_restores_nothing() {
        let mut app = app_with_history(3);
        assert_eq!(super::history::delete_history_rows(&mut app, &[2]), 1);

        // The toast is painted with its Undo button.
        let ctx = egui::Context::default();
        crate::theme::apply_current(&ctx);
        let mut texts = Vec::new();
        for _ in 0..2 {
            let raw = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::pos2(0.0, 0.0),
                    egui::vec2(1000.0, 700.0),
                )),
                ..Default::default()
            };
            let out = ctx.run_ui(raw, |ui| app.shell.toasts.show(ui.ctx()));
            texts = painted(&out.shapes);
            out.drop_without_applying_deltas();
        }
        assert!(
            texts.iter().any(|(t, _)| t == "Deleted 1 item"),
            "{texts:?}"
        );
        assert!(texts.iter().any(|(t, _)| t == "Undo"), "{texts:?}");

        // Once the toast has expired there is nothing to undo.
        app.shell.toasts.tick(
            std::time::Instant::now()
                + crate::feedback::ACTION_TTL
                + std::time::Duration::from_secs(3600),
        );
        assert!(!app.shell.toasts.press_action(crate::undo::UNDO_DELETE));
        crate::undo::poll(&mut app);
        assert_eq!(history_ids(&app), [1, 3]);
    }

    #[test]
    fn clear_history_asks_first() {
        let mut app = app_with_history(3);
        let ctx = egui::Context::default();
        crate::theme::apply_current(&ctx);
        let run = |app: &mut App, events: Vec<egui::Event>, ask: bool| {
            let raw = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::pos2(0.0, 0.0),
                    egui::vec2(1000.0, 700.0),
                )),
                events,
                ..Default::default()
            };
            let mut cleared = false;
            let out = ctx.run_ui(raw, |ui| {
                if ask {
                    crate::confirm::open(ui.ctx(), egui::Id::unique("confirm_clear_history"));
                }
                cleared = super::history::confirm_clear_history(app, ui.ctx());
            });
            let texts = painted(&out.shapes);
            out.drop_without_applying_deltas();
            (cleared, texts)
        };
        assert!(!run(&mut app, vec![], true).0);
        // A window is laid out in its first frame and painted from the next.
        assert!(!run(&mut app, vec![], false).0);
        let (cleared, texts) = run(&mut app, vec![], false);
        assert!(!cleared);
        assert!(
            texts.iter().any(|(t, _)| t == "Remove 3 history items?"),
            "{texts:?}"
        );
        assert_eq!(history_ids(&app), [1, 2, 3]);
        assert!(run(&mut app, key(egui::Key::Enter), false).0);
        assert!(history_ids(&app).is_empty());
    }
}

/// #1706: the Search tool's results table, message panes and worker.
#[cfg(test)]
mod search_tool_tests {
    use crate::App;
    use crate::net;
    use eframe::egui;

    fn seeded() -> App {
        let app = App::new(net::Shared::in_memory());
        for (id, host, body) in [
            (1u64, "a.example", "nothing here"),
            (2, "b.example", "needle-in-body"),
        ] {
            app.shared.history.push(net::HistEntry {
                id,
                method: "GET".into(),
                host: host.into(),
                port: 443,
                https: true,
                path: format!("/item{id}"),
                status: "200".into(),
                req_raw: format!(
                    "GET /item{id} HTTP/1.1\r\nHost: {host}\r\nX-Pane-Proof: only-in-request-{id}\r\n\r\n"
                )
                .into_bytes()
                .into(),
                resp_raw: Some(format!("HTTP/1.1 200 OK\r\n\r\n{body}").into_bytes().into()),
                ..Default::default()
            });
        }
        app
    }

    /// Run the started search to its end and take its results, as frames
    /// would; the join makes the test independent of timing.
    fn finish(app: &mut App) {
        app.search.job.as_mut().expect("a search is running").wait();
        app.search.poll();
        assert!(!app.search.is_running());
    }

    fn frame(
        app: &mut App,
        ctx: &egui::Context,
        events: Vec<egui::Event>,
    ) -> Vec<(String, egui::Rect)> {
        let raw = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::pos2(0.0, 0.0),
                egui::vec2(1400.0, 900.0),
            )),
            events,
            ..Default::default()
        };
        let out = ctx.run_ui(raw, |ui| {
            egui::CentralPanel::default().show(ui, |ui| super::search_view(app, ui));
        });
        let mut texts = Vec::new();
        for cs in &out.shapes {
            if let egui::epaint::Shape::Text(t) = &cs.shape {
                texts.push((t.galley.text().to_string(), t.visual_bounding_rect()));
            }
        }
        out.drop_without_applying_deltas();
        texts
    }

    /// Real frames: the hit is a table row; a click selects it and the
    /// panes below show its request and response.
    #[test]
    fn a_hit_row_can_be_selected_and_the_panes_show_its_message() {
        let mut app = seeded();
        app.search.query = "needle-in-body".into();
        app.search.start(&app.shared);
        finish(&mut app);
        assert_eq!(app.search.results.len(), 1);

        let ctx = egui::Context::default();
        let mut texts = Vec::new();
        for _ in 0..3 {
            texts = frame(&mut app, &ctx, Vec::new());
        }
        let has = |texts: &[(String, egui::Rect)], what: &str| {
            texts.iter().any(|(t, _)| t.contains(what))
        };
        for header in [
            "Tool", "Host", "Method", "URL", "Status", "Length", "Excerpt",
        ] {
            assert!(texts.iter().any(|(t, _)| t == header), "column {header}");
        }
        assert!(has(&texts, "1 result in 3 items"), "{texts:?}");
        assert!(!has(&texts, "only-in-request-2"), "no pane before a click");
        let at = texts
            .iter()
            .find(|(t, _)| t == "https://b.example/item2")
            .map(|(_, r)| r.center())
            .expect("the hit's URL cell");
        let button = |pressed| egui::Event::PointerButton {
            pos: at,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        frame(&mut app, &ctx, vec![egui::Event::PointerMoved(at)]);
        frame(&mut app, &ctx, vec![button(true)]);
        frame(&mut app, &ctx, vec![button(false)]);
        assert_eq!(app.search.sel, Some(0), "the click selected the row");
        for _ in 0..2 {
            texts = frame(&mut app, &ctx, Vec::new());
        }
        assert!(has(&texts, "only-in-request-2"), "request pane: {texts:?}");
        assert!(
            texts
                .iter()
                .filter(|(t, _)| t.contains("needle-in-body"))
                .count()
                >= 2,
            "the excerpt cell and the response pane: {texts:?}"
        );
    }

    /// The row menu's commands run on the hit's message, through the
    /// Logger's command code.
    #[test]
    fn a_hit_is_sent_to_the_other_tools() {
        let mut app = seeded();
        app.search.query = "needle-in-body".into();
        app.search.start(&app.shared);
        finish(&mut app);
        let tabs = app.shared.repeaters.lock().len();
        super::search_command(&mut app, 0, "repeater");
        let reps = app.shared.repeaters.lock();
        assert_eq!(reps.len(), tabs + 1);
        assert!(reps.last().unwrap().request.starts_with("GET /item2 "));
        assert_eq!(reps.last().unwrap().host, "b.example");
        drop(reps);
        assert!(app.shell.arrivals.contains(&crate::ui::Tab::Repeater));
        super::search_command(&mut app, 0, "organizer");
        assert_eq!(app.shared.organizer().lock().len(), 1);
        super::search_command(&mut app, 0, "cmp_resp");
        assert!(
            app.comparer
                .items
                .last()
                .unwrap()
                .ends_with("needle-in-body")
        );
    }

    /// The search does not run on the UI thread: with the history locked
    /// by this thread, starting returns, a frame's poll returns, and the
    /// search has looked at nothing; Cancel then ends it. The lock orders
    /// the threads, so there is nothing to wait for.
    #[test]
    fn a_search_over_a_large_history_runs_off_the_ui_thread_and_cancels() {
        let mut app = App::new(net::Shared::in_memory());
        app.shared
            .history
            .extend((1..=20_000u64).map(|i| net::HistEntry {
                id: i,
                host: "big.example".into(),
                path: format!("/{i}"),
                req_raw: b"GET / HTTP/1.1\r\n\r\n".to_vec().into(),
                resp_raw: Some(b"HTTP/1.1 200 OK\r\n\r\nsame".to_vec().into()),
                ..Default::default()
            }));
        app.search.query = "same".into();
        let shared = app.shared.clone();
        // An edit of a row runs with the lock held, so the search cannot have
        // read one yet.
        let edited = shared.history.update(1, |_| {
            app.search.start(&app.shared);
            app.search.poll();
            assert!(
                app.search.is_running(),
                "start returned; the search has not run"
            );
            assert!(app.search.results.is_empty());
            assert_eq!(app.search.progress.0, 0);
            assert!(super::search_status(&app).starts_with("Searching"));
            app.search.cancel();
        });
        assert!(edited);
        let ui_thread = std::thread::current().id();
        let job = app.search.job.as_mut().unwrap();
        job.wait();
        assert!(job.thread().is_some_and(|t| t != ui_thread));
        app.search.poll();
        let summary = app.search.summary.expect("the search ended");
        assert!(summary.cancelled && summary.searched <= 1, "{summary:?}");
        assert!(super::search_status(&app).starts_with("Cancelled"));
    }

    /// A bad regular expression is reported and starts nothing; sorting a
    /// finished search orders the rows without touching the results.
    #[test]
    fn errors_are_shown_and_a_column_sorts_the_rows() {
        let mut app = seeded();
        app.search.query = "(".into();
        app.search.opts.regex = true;
        app.search.start(&app.shared);
        assert!(!app.search.is_running());
        assert!(super::search_status(&app).starts_with("Invalid regular expression"));

        app.search.query = "HTTP/1.1".into();
        app.search.opts.regex = false;
        app.search.opts.tools =
            webprobe_core::search::SearchTools::only(webprobe_core::search::SearchSource::Proxy);
        app.search.start(&app.shared);
        finish(&mut app);
        assert_eq!(app.search.results.len(), 2);
        app.search.table.sort_col = 2;
        app.search.table.sort_asc = false;
        let ctx = egui::Context::default();
        frame(&mut app, &ctx, Vec::new());
        assert_eq!(app.search.order, [1, 0], "host descending");
        assert_eq!(app.search.results[0].id, 1);
    }
}

/// #1703: no user-facing message says "(s)".
#[cfg(test)]
mod plural_wording_tests {
    /// Every "(s)" in the app's sources sits inside a `plurals(...)` call,
    /// which turns it into the singular or the plural by its count.
    #[test]
    fn no_message_is_left_with_a_bracketed_s() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut stack = vec![root];
        let mut bad = Vec::new();
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).expect("src is readable") {
                let path = entry.expect("entry").path();
                if path.is_dir() {
                    stack.push(path);
                    continue;
                }
                let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if !name.ends_with(".rs") || name.ends_with("tests.rs") {
                    continue;
                }
                let text = std::fs::read_to_string(&path).expect("source");
                let mut from = 0;
                while let Some(at) = text[from..].find("(s)") {
                    let at = from + at;
                    from = at + 3;
                    let line_start = text[..at].rfind('\n').map_or(0, |i| i + 1);
                    let line = &text[line_start..];
                    let line = &line[..line.find('\n').unwrap_or(line.len())];
                    let code = line.trim_start();
                    // Comments, pattern bindings such as `Some(s)`, and the
                    // "http(s)" spelling are not messages.
                    if code.starts_with("//")
                        || !line.contains('"')
                        || text[..at].ends_with("http")
                        || text[..at].ends_with("Some")
                        || text[..at].ends_with("Ok")
                        || text[..at].ends_with("to_string")
                    {
                        continue;
                    }
                    // Code such as `summary_line(s))`, not a message.
                    if text[at + 3..].starts_with(')') {
                        continue;
                    }
                    // The call the marker is in must be plurals(): it opens
                    // a few lines above at most.
                    let mut window = at.saturating_sub(500);
                    while !text.is_char_boundary(window) {
                        window += 1;
                    }
                    if !text[window..at].contains("plurals(") {
                        let line_no = text[..at].matches('\n').count() + 1;
                        bad.push(format!("{}:{line_no}", path.display()));
                    }
                }
            }
        }
        assert!(bad.is_empty(), "\"(s)\" outside plurals(): {bad:#?}");
    }
}

/// #1698: every dialog closes on Escape, one window per key press, and
/// none of them folds to a title bar.
#[cfg(test)]
mod dialog_key_tests {
    use crate::App;
    use crate::net;
    use crate::ui::Tab;
    use eframe::egui;

    fn frame(ctx: &egui::Context, app: &mut App, events: Vec<egui::Event>) {
        let raw = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::pos2(0.0, 0.0),
                egui::vec2(1400.0, 900.0),
            )),
            events,
            ..Default::default()
        };
        let out = ctx.run_ui(raw, |ui| {
            super::show(app, ui);
            // Drawn by the frame loop in main.rs, after the tabs.
            crate::intruder_history::show(app, ui.ctx());
            crate::extensions_ui::show_ai_consent(app, ui.ctx());
            crate::extensions_ui::show_java_ask(app, ui.ctx());
        });
        out.drop_without_applying_deltas();
    }

    /// An app whose project is never written: closing Settings saves the
    /// project, which a test must not do in the working directory.
    fn new_app() -> App {
        let mut app = App::new(net::Shared::in_memory());
        app.proj.load_failed = true;
        app
    }

    fn escape() -> Vec<egui::Event> {
        vec![egui::Event::Key {
            key: egui::Key::Escape,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        }]
    }

    /// One dialog: the tab it is drawn in, how it is opened and how to
    /// tell that it is open.
    struct Case {
        name: &'static str,
        tab: Tab,
        open: Open,
        is_open: IsOpen,
    }

    type Open = Box<dyn Fn(&mut App, &egui::Context)>;
    type IsOpen = Box<dyn Fn(&App, &egui::Context) -> bool>;

    fn case(
        name: &'static str,
        tab: Tab,
        open: impl Fn(&mut App, &egui::Context) + 'static,
        is_open: impl Fn(&App, &egui::Context) -> bool + 'static,
    ) -> Case {
        Case {
            name,
            tab,
            open: Box::new(open),
            is_open: Box::new(is_open),
        }
    }

    fn flag(ctx: &egui::Context, id: egui::Id) -> bool {
        ctx.data_mut(|d| d.get_temp::<bool>(id)).unwrap_or(false)
    }

    fn repeater_tab(app: &mut App) {
        if app.shared.repeaters.lock().is_empty() {
            app.shared
                .repeaters
                .lock()
                .push(crate::repeater_groups::new_tab(
                    1,
                    "h.test",
                    80,
                    false,
                    "GET / HTTP/1.1\r\nHost: h.test\r\n\r\n".into(),
                ));
        }
    }

    /// A finished attack of one result.
    fn finished_run() -> std::sync::Arc<crate::intruder_run::RunState> {
        crate::intruder_run::RunState::restored(
            crate::intruder::Template::parse("GET /?p=§1§ HTTP/1.1\r\nHost: h.test\r\n\r\n")
                .unwrap(),
            crate::intruder::AttackType::Sniper,
            ("h.test".into(), 80, false),
            Default::default(),
            vec![crate::intruder_run::ResultRow {
                number: 1,
                payloads: vec![Some("p1".into())],
                status: "200".into(),
                length: 10,
                request: b"GET /?p=p1 HTTP/1.1\r\n\r\n".to_vec(),
                response: Some(b"HTTP/1.1 200 OK\r\n\r\nok".to_vec()),
                ..Default::default()
            }],
        )
    }

    fn cases() -> Vec<Case> {
        let mut v = vec![
            case(
                "Settings",
                Tab::Dashboard,
                |a, _| a.shell.settings_open = true,
                |a, _| a.shell.settings_open,
            ),
            case(
                "Project file",
                Tab::Dashboard,
                |_, c| {
                    c.data_mut(|d| d.insert_temp(super::menus::project_window_id(), true));
                },
                |_, c| flag(c, super::menus::project_window_id()),
            ),
            case(
                "Import Burp items",
                Tab::Dashboard,
                |_, c| {
                    c.data_mut(|d| d.insert_temp(super::menus::burp_items_window_id(), true));
                },
                |_, c| flag(c, super::menus::burp_items_window_id()),
            ),
            case(
                "Import Burp project",
                Tab::Dashboard,
                |_, c| {
                    c.data_mut(|d| d.insert_temp(super::menus::burp_project_window_id(), true));
                },
                |_, c| flag(c, super::menus::burp_project_window_id()),
            ),
            case(
                "Export Burp project",
                Tab::Dashboard,
                |_, c| {
                    c.data_mut(|d| d.insert_temp(super::menus::burp_export_window_id(), true));
                },
                |_, c| flag(c, super::menus::burp_export_window_id()),
            ),
            case(
                "Save attack config",
                Tab::Dashboard,
                |_, c| crate::intruder_ui::attack_config::open(c, true, false),
                |_, c| {
                    use crate::intruder_ui::attack_config::{Dialog, dialog_id};
                    c.data_mut(|d| d.get_temp::<Option<Dialog>>(dialog_id()))
                        .flatten()
                        .is_some()
                },
            ),
            case(
                "Project (the start window)",
                Tab::Dashboard,
                |a, _| a.proj.chooser.open = true,
                |a, _| a.proj.chooser.open,
            ),
            case(
                "Event log",
                Tab::Dashboard,
                |a, _| a.shell.event_log_open = true,
                |a, _| a.shell.event_log_open,
            ),
            case(
                "Show in browser",
                Tab::Dashboard,
                |a, _| a.hist.browser_url = Some(("Show in browser".into(), "http://x/".into())),
                |a, _| a.hist.browser_url.is_some(),
            ),
            case(
                "CSRF PoC generator",
                Tab::Dashboard,
                |a, _| a.hist.csrf_poc = Some("<html></html>".into()),
                |a, _| a.hist.csrf_poc.is_some(),
            ),
            case(
                "HTTP history",
                Tab::Dashboard,
                |a, _| a.hist.window_open = true,
                |a, _| a.hist.window_open,
            ),
            case(
                "Site map window",
                Tab::Dashboard,
                |a, _| a.target.open_window(),
                |a, _| a.target.window.is_some(),
            ),
            case(
                "Add notes",
                Tab::Dashboard,
                |a, _| {
                    a.target.note_edit = Some(crate::target_view::NoteEdit {
                        keys: vec![1],
                        text: String::new(),
                    })
                },
                |a, _| a.target.note_edit.is_some(),
            ),
            case(
                "Analyze target",
                Tab::Dashboard,
                |a, _| (a.eng.analyze).open_for(&a.shared, "http://h.test", "/"),
                |a, _| a.eng.analyze.open.is_some(),
            ),
            case(
                "Report issues",
                Tab::Dashboard,
                |a, _| a.eng.report.open = true,
                |a, _| a.eng.report.open,
            ),
            case(
                "Find results",
                Tab::Dashboard,
                |a, _| {
                    a.eng.find = Some(crate::engagement::FindResults {
                        title: "Technologies".into(),
                        column: "Technology",
                        rows: vec![("http://h.test/".into(), "Nginx".into())],
                        sel: None,
                    })
                },
                |a, _| a.eng.find.is_some(),
            ),
            case(
                "Discover content",
                Tab::Dashboard,
                |a, _| a.eng.discovery.open = true,
                |a, _| a.eng.discovery.open,
            ),
            case(
                "Compare site maps",
                Tab::Dashboard,
                |a, _| a.eng.compare.open = true,
                |a, _| a.eng.compare.open,
            ),
            case(
                "Create an issue",
                Tab::Dashboard,
                |a, _| {
                    assert!(a.eng.manual_issue.open_multi(
                        crate::manual_issue_ui::Pick::Create,
                        "x.test",
                        443,
                        true,
                        &[(b"GET / HTTP/1.1\r\nHost: x.test\r\n\r\n".as_slice(), None)],
                    ))
                },
                |a, _| a.eng.manual_issue.create.is_some(),
            ),
            case(
                "Add to an issue",
                Tab::Dashboard,
                |a, _| {
                    assert!(a.eng.manual_issue.open_multi(
                        crate::manual_issue_ui::Pick::AddTo,
                        "x.test",
                        443,
                        true,
                        &[(b"GET / HTTP/1.1\r\nHost: x.test\r\n\r\n".as_slice(), None)],
                    ))
                },
                |a, _| a.eng.manual_issue.add_is_open(),
            ),
            case(
                "WebProbe AI",
                Tab::Dashboard,
                |a, _| {
                    let (tx, _rx) = std::sync::mpsc::channel();
                    a.ext
                        .ai_consent
                        .pending
                        .lock()
                        .unwrap()
                        .push_back(("ext".into(), tx));
                },
                |a, _| !a.ext.ai_consent.pending.lock().unwrap().is_empty(),
            ),
            case(
                "Java needed",
                Tab::Dashboard,
                |a, _| {
                    let (tx, _rx) = std::sync::mpsc::channel();
                    *a.ext.java_ask.pending.lock().unwrap() = Some(tx);
                },
                |a, _| a.ext.java_ask.pending.lock().unwrap().is_some(),
            ),
            case(
                "New live task",
                Tab::Dashboard,
                |a, _| a.dash.new_live_open = true,
                |a, _| a.dash.new_live_open,
            ),
            case(
                "New scan",
                Tab::Dashboard,
                |a, _| a.dash.new_scan_open = true,
                |a, _| a.dash.new_scan_open,
            ),
            case(
                "Add comment",
                Tab::Dashboard,
                |a, _| a.dash.audit_comment = Some((1, String::new())),
                |a, _| a.dash.audit_comment.is_some(),
            ),
            case(
                "Save attack? (closing an attack)",
                Tab::Dashboard,
                |a, _| {
                    a.intr.x.run = Some(finished_run());
                    a.dash.attacks.pending = Some(crate::intruder_history::PendingClose {
                        target: crate::intruder_history::CloseTarget::Tab(a.intr.active_tab()),
                        prompt: crate::intruder_history::Prompt::SaveAttack { can_save: false },
                        dont_ask: false,
                    })
                },
                |a, _| a.dash.attacks.pending.is_some(),
            ),
            case(
                "Intruder attack results",
                Tab::Intruder,
                |a, _| {
                    a.intr.req = "GET /?p=§1§ HTTP/1.1\r\nHost: h.test\r\n\r\n".into();
                    a.intr.target = "http://h.test".into();
                    a.intr.x.run = Some(finished_run());
                    a.intr.win.open = true;
                },
                // Closing it asks "Save attack?" first: the close was asked
                // for once that question is up.
                |a, _| a.intr.win.open && a.dash.attacks.pending.is_none(),
            ),
            case(
                "Create Repeater tab group",
                Tab::Repeater,
                |a, _| {
                    repeater_tab(a);
                    let tab = a.shared.repeaters.lock()[0].id;
                    a.repeater.groups.dialog = Some(crate::repeater_groups::GroupDialog {
                        group: None,
                        tab,
                        name: String::new(),
                        colour: 0,
                    });
                },
                |a, _| a.repeater.groups.dialog.is_some(),
            ),
            case(
                "Configure target details",
                Tab::Repeater,
                |a, _| {
                    repeater_tab(a);
                    super::repeater::open_target_dialog(a, false);
                },
                |a, _| a.repeater.target_dialog.is_some(),
            ),
            case(
                "New WebSocket tab",
                Tab::Repeater,
                |a, _| {
                    repeater_tab(a);
                    a.rops.new_ws_url = Some("wss://".into());
                },
                |a, _| a.rops.new_ws_url.is_some(),
            ),
            case(
                "Rename collection",
                Tab::Organizer,
                |a, _| a.org.rename_modal = Some(a.org.coll),
                |a, _| a.org.rename_modal.is_some(),
            ),
            case(
                "Share collection",
                Tab::Organizer,
                |a, _| {
                    let id = a.shared.organizer().lock().add_collection("to share");
                    a.org.share_modal = Some(id);
                },
                |a, _| a.org.share_modal.is_some(),
            ),
            case(
                "Load extension",
                Tab::Extensions,
                |a, _| a.ext.add_open = true,
                |a, _| a.ext.add_open,
            ),
            case(
                "Compare result",
                Tab::Comparer,
                |a, _| {
                    let words = crate::compare::Unit::Words;
                    let made = crate::compare::compare(b"one two", b"one three", words);
                    a.comparer.result = Some(made.into());
                    a.comparer.window = Some((0, 1, false));
                },
                |a, _| a.comparer.window.is_some(),
            ),
        ];
        #[cfg(feature = "agent")]
        v.push(case(
            "New agent task",
            Tab::Dashboard,
            |a, _| a.dash.new_agent_open = true,
            |a, _| a.dash.new_agent_open,
        ));
        v
    }

    /// One frame in a window of `size`: the texts drawn, each with the part
    /// of it that can be seen.
    fn drawn(
        ctx: &egui::Context,
        app: &mut App,
        size: egui::Vec2,
        events: Vec<egui::Event>,
    ) -> Vec<(String, egui::Rect)> {
        let raw = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
            events,
            ..Default::default()
        };
        let out = ctx.run_ui(raw, |ui| {
            super::show(app, ui);
            crate::intruder_history::show(app, ui.ctx());
            crate::extensions_ui::show_ai_consent(app, ui.ctx());
            crate::extensions_ui::show_java_ask(app, ui.ctx());
        });
        let mut texts = Vec::new();
        for shape in &out.shapes {
            if let egui::Shape::Text(t) = &shape.shape {
                let rect = t.visual_bounding_rect();
                let seen = rect.intersect(shape.clip_rect);
                if seen.height() > rect.height() - 1.0 && seen.width() > rect.width() - 1.0 {
                    texts.push((t.galley.text().to_string(), rect));
                }
            }
        }
        out.drop_without_applying_deltas();
        texts
    }

    /// The smallest window the app is used in, and that of the issue.
    const SIZES: [egui::Vec2; 2] = [egui::vec2(1024.0, 640.0), egui::vec2(1440.0, 900.0)];

    /// #2170: no dialog is larger than the window.
    #[test]
    fn every_dialog_fits_in_the_window() {
        let mut failed = Vec::new();
        for size in SIZES {
            let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, size).expand(0.5);
            for c in cases() {
                let mut app = new_app();
                let ctx = egui::Context::default();
                crate::theme::apply_current(&ctx);
                app.tab = c.tab;
                drawn(&ctx, &mut app, size, vec![]);
                (c.open)(&mut app, &ctx);
                for _ in 0..5 {
                    drawn(&ctx, &mut app, size, vec![]);
                }
                // What a window loads beside the drawing can arrive in any
                // frame and change its height; it is moved in the next one.
                let mut rects = crate::dialog::testing::rects(&ctx);
                for _ in 0..50 {
                    let before = std::mem::replace(&mut rects, {
                        drawn(&ctx, &mut app, size, vec![]);
                        crate::dialog::testing::rects(&ctx)
                    });
                    if rects == before && rects.iter().all(|r| screen.contains_rect(*r)) {
                        break;
                    }
                }
                assert!(!rects.is_empty(), "{}: did not open", c.name);
                failed.extend(
                    rects
                        .into_iter()
                        .filter(|r| !screen.contains_rect(*r))
                        .map(|r| format!("{} in {size:?}: {r:?}", c.name)),
                );
            }
        }
        assert!(failed.is_empty(), "{failed:#?}");
    }

    /// #2170: hundreds of lines in a scan dialog leave its buttons in view,
    /// and the field that is typed in keeps the keyboard.
    #[test]
    fn a_long_list_leaves_the_scan_dialogs_buttons_in_view() {
        let list: String = (0..586)
            .map(|n| format!("http://127.0.0.1/page/{n}\n"))
            .collect();
        let mut dialogs: Vec<(Open, [&str; 2])> = vec![(
            Box::new(|a, _| {
                a.dash.new_scan_open = true;
                a.dash.new_scan_new_pool = true;
            }),
            ["OK", "Cancel"],
        )];
        #[cfg(feature = "agent")]
        dialogs.push((
            Box::new(|a, _| a.dash.new_agent_open = true),
            ["Start task", "Cancel"],
        ));
        for size in SIZES {
            for (open, buttons) in &dialogs {
                let mut app = new_app();
                let ctx = egui::Context::default();
                crate::theme::apply_current(&ctx);
                app.tab = Tab::Dashboard;
                open(&mut app, &ctx);
                for _ in 0..3 {
                    drawn(&ctx, &mut app, size, vec![]);
                }
                // Pasted into the list, below its name.
                let named = |(text, _): &&(String, egui::Rect)| {
                    text == "URLs to scan" || text.starts_with("Scope origins")
                };
                let texts = drawn(&ctx, &mut app, size, vec![]);
                let name = texts.iter().find(named).expect("the list is in view").1;
                let field = name.left_bottom() + egui::vec2(20.0, 16.0);
                let press = |pressed| egui::Event::PointerButton {
                    pos: field,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                };
                drawn(&ctx, &mut app, size, vec![egui::Event::PointerMoved(field)]);
                drawn(&ctx, &mut app, size, vec![press(true)]);
                drawn(&ctx, &mut app, size, vec![press(false)]);
                let lists = |a: &App| [a.dash.new_scan_urls.len(), a.dash.new_agent_scope.len()];
                drawn(&ctx, &mut app, size, vec![egui::Event::Paste(list.clone())]);
                app.dash.new_scan_exclude = list.clone();
                app.dash.new_agent_goal = list.clone();
                for _ in 0..4 {
                    drawn(&ctx, &mut app, size, vec![]);
                }
                let before = lists(&app);
                assert!(before.contains(&list.len()), "{before:?}");
                let texts = drawn(&ctx, &mut app, size, vec![egui::Event::Text("y".into())]);
                assert_ne!(lists(&app), before, "the field keeps the keyboard");
                let window = crate::dialog::testing::rects(&ctx)[0];
                assert!(window.max.y <= size.y + 0.5, "{window:?} in {size:?}");
                for button in buttons {
                    let seen = |(text, at): &(String, egui::Rect)| {
                        text == button && window.contains_rect(*at)
                    };
                    assert!(texts.iter().any(seen), "{button} in {size:?}: {window:?}");
                }
            }
        }
    }

    #[test]
    fn escape_closes_every_dialog() {
        let mut failed = Vec::new();
        for c in cases() {
            let mut app = new_app();
            let ctx = egui::Context::default();
            crate::theme::apply_current(&ctx);
            app.tab = c.tab;
            frame(&ctx, &mut app, vec![]);
            (c.open)(&mut app, &ctx);
            for _ in 0..3 {
                frame(&ctx, &mut app, vec![]);
            }
            if !(c.is_open)(&app, &ctx) {
                failed.push(format!("{}: did not open", c.name));
                continue;
            }
            frame(&ctx, &mut app, escape());
            frame(&ctx, &mut app, vec![]);
            if (c.is_open)(&app, &ctx) {
                failed.push(format!("{}: still open after Escape", c.name));
            }
        }
        assert!(failed.is_empty(), "{failed:#?}");
    }

    /// "Edit target" is drawn under a held message only: on its own here.
    #[test]
    fn escape_closes_the_intercept_target_dialog() {
        let mut app = new_app();
        let ctx = egui::Context::default();
        app.icpt.target_open = true;
        crate::dialog::testing::frame(&ctx, vec![], |ui| {
            super::proxy::edit_target_window(&mut app, ui)
        });
        assert!(app.icpt.target_open);
        crate::dialog::testing::frames_then_escape(&ctx, |ui| {
            super::proxy::edit_target_window(&mut app, ui)
        });
        assert!(!app.icpt.target_open);
    }

    /// Two dialogs open: the first Escape closes the one in front, the
    /// second the one under it.
    #[test]
    fn one_escape_closes_one_dialog() {
        let mut app = new_app();
        let ctx = egui::Context::default();
        app.shell.settings_open = true;
        frame(&ctx, &mut app, vec![]);
        frame(&ctx, &mut app, vec![]);
        // Opened later: in front of Settings, though drawn before it.
        app.shell.event_log_open = true;
        frame(&ctx, &mut app, vec![]);
        frame(&ctx, &mut app, vec![]);
        frame(&ctx, &mut app, escape());
        assert!(app.shell.settings_open && !app.shell.event_log_open);
        frame(&ctx, &mut app, escape());
        assert!(!app.shell.settings_open);
    }

    /// The command palette is drawn over the windows: Escape closes it and
    /// leaves the dialog under it open.
    #[test]
    fn escape_closes_the_palette_before_a_dialog() {
        let mut app = new_app();
        let ctx = egui::Context::default();
        app.shell.settings_open = true;
        app.shell.palette.open = true;
        frame(&ctx, &mut app, vec![]);
        frame(&ctx, &mut app, vec![]);
        frame(&ctx, &mut app, escape());
        assert!(!app.shell.palette.open);
        assert!(
            app.shell.settings_open,
            "Settings stays for the next Escape"
        );
        frame(&ctx, &mut app, vec![]);
        frame(&ctx, &mut app, escape());
        assert!(!app.shell.settings_open);
    }

    /// Settings has no collapse triangle: a double click on its title bar,
    /// which folds a collapsible window, leaves it as it is.
    #[test]
    fn settings_is_not_collapsible() {
        let mut app = new_app();
        let ctx = egui::Context::default();
        app.shell.settings_open = true;
        for _ in 0..3 {
            frame(&ctx, &mut app, vec![]);
        }
        // The only window open: the top one.
        let layer = ctx.top_layer_id().expect("the Settings window is shown");
        let rect = ctx
            .memory(|m| m.area_rect(layer.id))
            .expect("the Settings window is laid out");
        // Where the triangle of a collapsible window is, and the title bar.
        let triangle = rect.left_top() + egui::vec2(14.0, 14.0);
        let bar = rect.center_top() + egui::vec2(0.0, 14.0);
        let press = |pos, pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        for pos in [triangle, bar, bar] {
            frame(&ctx, &mut app, vec![egui::Event::PointerMoved(pos)]);
            frame(&ctx, &mut app, vec![press(pos, true)]);
            frame(&ctx, &mut app, vec![press(pos, false)]);
        }
        frame(&ctx, &mut app, vec![]);
        let state =
            egui::collapsing_header::CollapsingState::load(&ctx, layer.id.with("collapsing"));
        assert!(
            state.is_none_or(|s| s.is_open()),
            "Settings folded to its title bar"
        );
        assert!(app.shell.settings_open);
    }
}

/// #1705: Intruder's tabs are drawn as Repeater's are, with a close cross.
#[cfg(test)]
mod intruder_tab_strip_tests {
    use super::*;

    #[test]
    fn each_intruder_tab_has_a_close_cross_and_the_cross_closes_it() {
        let mut app = App::new(net::Shared::in_memory());
        app.intr.new_tab(None);
        app.intr.new_tab(None);
        let tabs = app.intr.tab_names().len();
        assert!(tabs >= 3);
        let ctx = egui::Context::default();
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(900.0, 300.0));
        let frame = |events: Vec<egui::Event>, app: &mut App| {
            let raw = egui::RawInput {
                screen_rect: Some(screen),
                events,
                ..Default::default()
            };
            let mut crosses = Vec::new();
            let out = ctx.run_ui(raw, |ui| {
                egui::CentralPanel::default().show(ui, |ui| {
                    crate::ui::intruder_tab::intruder_tab_strip(app, ui)
                });
            });
            for cs in &out.shapes {
                if let egui::epaint::Shape::Text(t) = &cs.shape
                    && t.galley.text() == crate::repeater_ops::CLOSE_CROSS
                {
                    crosses.push(t.visual_bounding_rect().center());
                }
            }
            out.drop_without_applying_deltas();
            crosses
        };
        frame(Vec::new(), &mut app);
        let crosses = frame(Vec::new(), &mut app);
        assert_eq!(crosses.len(), tabs, "one cross per tab");
        let at = crosses[0];
        frame(vec![egui::Event::PointerMoved(at)], &mut app);
        for pressed in [true, false] {
            frame(
                vec![egui::Event::PointerButton {
                    pos: at,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                }],
                &mut app,
            );
        }
        assert_eq!(app.intr.tab_names().len(), tabs - 1, "the first tab closed");
    }
}

/// #1700: Comparer's Clear asks first.
#[cfg(test)]
mod comparer_clear_tests {
    use super::*;
    use crate::dialog::testing::{frame, key};

    #[test]
    fn clearing_the_comparer_needs_a_yes() {
        let mut app = App::new(net::Shared::in_memory());
        app.comparer.push_bytes(b"one");
        app.comparer.push_bytes(b"two");
        let ctx = egui::Context::default();
        let id = egui::Id::unique("confirm_clear_comparer");
        let draw = |events: Vec<egui::Event>, app: &mut App| {
            frame(&ctx, events, |ui| {
                egui::CentralPanel::default().show(ui, |ui| crate::ui::views::comparer(app, ui));
            });
        };
        draw(Vec::new(), &mut app);
        crate::confirm::open(&ctx, id);
        draw(Vec::new(), &mut app);
        draw(key(egui::Key::Escape), &mut app);
        draw(Vec::new(), &mut app);
        assert_eq!(app.comparer.items.len(), 2, "Escape keeps the items");
        crate::confirm::open(&ctx, id);
        draw(Vec::new(), &mut app);
        draw(key(egui::Key::Enter), &mut app);
        assert!(app.comparer.items.is_empty(), "Enter clears them");
    }
}

/// #1705: the Logger's filter strip says what the view filter narrows to.
#[cfg(test)]
mod logger_filter_strip {
    use crate::logger::LogQuery;
    use crate::ui::views::logger_view_summary;

    #[test]
    fn the_summary_names_each_view_filter_that_is_set() {
        assert_eq!(
            logger_view_summary(&LogQuery::default()),
            "Showing all items"
        );
        let q = LogQuery {
            tool: Some("Proxy".into()),
            status_class: Some(4),
            mime: " json ".into(),
            ..Default::default()
        };
        assert_eq!(
            logger_view_summary(&q),
            "Showing only Proxy; status 4xx; MIME type containing \"json\""
        );
        let q = LogQuery {
            status_class: Some(5),
            ..Default::default()
        };
        assert_eq!(logger_view_summary(&q), "Status 5xx");
        let mut q = LogQuery::default();
        q.methods.show_options = false;
        assert_eq!(logger_view_summary(&q), "Hiding OPTIONS requests");
        q.methods = Default::default();
        q.ticks.in_scope_only = true;
        q.ticks.only_notes = true;
        assert_eq!(logger_view_summary(&q), "In scope only; with notes only");
    }

    /// Burp's "Filter by request type" and "Filter by annotation": each tick
    /// alone, on the table's own rows; the scope is the project's and is
    /// followed when it changes.
    #[test]
    fn the_ticks_narrow_the_rows_of_the_table() {
        use crate::logger::{LogEntry, LogTicks};
        use webprobe_core::net;
        let shared = net::Shared::in_memory();
        let mut app = crate::App::new(shared.clone());
        let row = |path: &str, answered: bool| LogEntry {
            tool: "Repeater".into(),
            method: "GET".into(),
            host: "a.test".into(),
            port: 80,
            path: path.into(),
            status: if answered {
                "200".into()
            } else {
                String::new()
            },
            resp_len: if answered { 20 } else { 0 },
            ..Default::default()
        };
        {
            let mut store = app.log.store.lock();
            store.logger.push(LogEntry {
                note: "look".into(),
                ..row("/noted", true)
            });
            store.logger.push(LogEntry {
                highlight: Some(1),
                ..row("/marked", true)
            });
            store.logger.push(row("/silent", false));
            store.logger.push(row("/query?x=1", true));
            store.logger.push(LogEntry {
                host: "b.test".into(),
                param_count: Some(2),
                ..row("/form", true)
            });
        }
        let ctx = egui::Context::default();
        let mut shown = |ticks: LogTicks| -> Vec<String> {
            app.log.filter.ticks = ticks;
            ctx.run_ui(Default::default(), |ui| {
                crate::ui::views::logger_view(&mut app, ui);
            })
            .drop_without_applying_deltas();
            let store = app.log.store.clone();
            let mut state = store.lock();
            let items = state.items(&app.shared.history);
            let mut ids = app.log.rows_cache.rows().to_vec();
            ids.sort_unstable();
            ids.iter()
                .map(|id| state.logger.get(*id, &items).unwrap().path)
                .collect()
        };
        let none = LogTicks::default();
        assert_eq!(shown(none).len(), 5);
        let only = LogTicks {
            hide_without_response: true,
            ..none
        };
        assert_eq!(shown(only), ["/noted", "/marked", "/query?x=1", "/form"]);
        let only = LogTicks {
            only_parameterized: true,
            ..none
        };
        assert_eq!(shown(only), ["/query?x=1", "/form"]);
        let only = LogTicks {
            only_notes: true,
            ..none
        };
        assert_eq!(shown(only), ["/noted"]);
        let only = LogTicks {
            only_highlighted: true,
            ..none
        };
        assert_eq!(shown(only), ["/marked"]);
        let only = LogTicks {
            in_scope_only: true,
            ..none
        };
        assert!(shown(only).is_empty(), "nothing is in an empty scope");
        shared.scope.lock().add_url("http://b.test/", true);
        assert_eq!(shown(only), ["/form"]);
    }
}

/// #1666: the Source column (18, after "Diff count") sorts by the source's
/// name; the Bambda custom column keeps the last place after it.
#[test]
fn history_source_column_sorts_by_the_source_name() {
    let row = |source: net::HistSource| net::HistEntry {
        source,
        ..Default::default()
    };
    let key = |source| history_sort_key(&row(source), 18, None);
    assert_eq!(key(net::HistSource::Proxy), "Proxy");
    assert_eq!(key(net::HistSource::Scanner), "Scanner");
    assert_eq!(key(net::HistSource::Crawler), "Crawler");
    let custom = |_: u64| "custom".to_string();
    assert_eq!(
        history_sort_key(&row(net::HistSource::Scanner), 22, Some(&custom)),
        "custom"
    );
}

/// #2356: rows added from a Burp project are numbered on from the rows there
/// are, so "Burp #" shows by itself; without another number it is not there.
#[test]
fn the_burp_number_column_shows_when_rows_have_another_number() {
    use webprobe_core::burp_project::ProjectBurpOrigin;
    let mut app = crate::App::new(net::Shared::in_memory());
    let origin = |numbers: Vec<(u64, u64, u32)>| ProjectBurpOrigin {
        path: "a.burp".into(),
        numbers,
        ..Default::default()
    };
    for id in [1, 2, 3] {
        app.shared.history.push(net::HistEntry {
            id,
            host: "h.test".into(),
            ..Default::default()
        });
    }
    let shown = |app: &mut crate::App| {
        let ctx = egui::Context::default();
        ctx.enable_accesskit();
        let mut texts = String::new();
        for _ in 0..3 {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(2600.0, 900.0),
                )),
                ..Default::default()
            };
            let out = ctx.run_ui(input, |ui| crate::ui::history::proxy_history(app, ui));
            texts = format!("{:?}", out.platform_output.accesskit_update);
            out.drop_without_applying_deltas();
        }
        (texts.contains("Burp #"), texts.contains("\"1486\""))
    };
    let mut data = crate::project_io::project_snapshot(&mut app);
    data.burp_origin = Some(origin(vec![(1, 2, 1)]));
    crate::project_io::apply_project(&mut app, &data, true);
    assert_eq!(shown(&mut app), (false, false));
    data.burp_origin = Some(origin(vec![(2, 3, 1485)]));
    crate::project_io::apply_project(&mut app, &data, true);
    assert_eq!(shown(&mut app), (true, true));
}

/// The two response timers sort by the number, and a row without a timing has
/// no text.
#[test]
fn history_sorts_by_the_start_and_the_end_of_the_response() {
    let key = |start_nanos: Option<u64>, column: usize| {
        let timing = start_nanos.map(|n| webprobe_core::hist::Timing {
            sent_ms: 1,
            start_nanos: Some(n),
            end_nanos: start_nanos.map(|n| n * 2),
            connection: 0,
        });
        let row = net::HistEntry {
            timing,
            ..Default::default()
        };
        history_sort_key(&row, column, None)
    };
    for column in [19, 20] {
        assert!(key(Some(9_000_000), column) < key(Some(120_000_000), column));
        assert_eq!(key(None, column), "");
    }
    assert!(key(Some(9_000_000), 19) < key(Some(9_000_000), 20));
}

/// #1694: the history filter does not parse a response again once its MIME
/// type is on the row, and a replaced response is worked out afresh.
#[cfg(test)]
mod history_mime_memo {
    use webprobe_core::net;

    fn row(content_type: &str, body: &str) -> net::HistEntry {
        net::HistEntry {
            id: 1,
            resp_raw: Some(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
                .into(),
            ),
            ..Default::default()
        }
    }

    #[test]
    fn the_mime_type_is_kept_on_the_row_and_follows_a_replaced_response() {
        let mut e = row("application/json", "{\"a\":1}");
        assert_eq!(net::burp_mime_of(&e), "JSON");
        // Kept: a clone carries it, and asking again gives the same.
        let copy = e.clone();
        assert_eq!(net::burp_mime_of(&copy), "JSON");
        // The response moved to the on-disk store is the same response.
        let stored = e.clone().spilled();
        assert_eq!(net::burp_mime_of(&stored), "JSON");
        // A different response on the same row is worked out again, also
        // when it is exactly as long as the one before.
        e.resp_raw = row("text/css        ", "a{b:c} ").resp_raw;
        assert_eq!(
            e.resp_raw.as_ref().map(|r| r.len()),
            copy.resp_raw.as_ref().map(|r| r.len())
        );
        assert_eq!(net::burp_mime_of(&e), "CSS");
        e.resp_raw = None;
        assert_eq!(net::burp_mime_of(&e), "");
    }
}

/// The Dashboard keeps its Audit items rows between frames and still shows
/// every change: a new row, an edited one, a removed one, a phase it is
/// sorted by, a removed task.
#[test]
fn dashboard_audit_items_follow_every_change() {
    use webprobe_core::scan::audit_record::{AuditRecords, Phase};
    let shared = net::Shared::in_memory();
    let row = |id: u64| net::HistEntry {
        id,
        host: "a.test".into(),
        path: format!("/{id}"),
        audited: true,
        ..Default::default()
    };
    shared.history.extend([row(1), row(2)]);
    let mut app = App::new(shared.clone());
    app.tab = Tab::Dashboard;
    app.dash.task = crate::dash_view::DashCard::Audit;
    app.dash.sub = 1;
    let ctx = egui::Context::default();
    let ids = |app: &mut App| -> Vec<u64> {
        let raw = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1440.0, 900.0),
            )),
            ..Default::default()
        };
        ctx.run_ui(raw, |ui| show(app, ui))
            .drop_without_applying_deltas();
        app.dash.items_rows.iter().map(|e| e.id).collect()
    };
    assert_eq!(ids(&mut app), [2, 1]);
    let kept = app.dash.items_rows.rows().clone();
    ids(&mut app);
    assert!(std::sync::Arc::ptr_eq(&kept, app.dash.items_rows.rows()));
    shared.history.push(row(3));
    assert_eq!(ids(&mut app), [3, 2, 1]);
    shared.history.update(2, |e| e.audited = false);
    assert_eq!(ids(&mut app), [3, 1]);
    // By active phase: "Done" sorts before "Queued".
    app.dash.items_table.sort_col = 6;
    app.dash.items_table.sort_asc = true;
    let records = AuditRecords::of(&shared);
    records.update(1, |r| r.active = Some(Phase::Done));
    records.update(3, |r| r.active = Some(Phase::Queued));
    assert_eq!(ids(&mut app), [1, 3]);
    records.update(1, |r| r.active = Some(Phase::Running));
    assert_eq!(ids(&mut app), [3, 1]);
    shared.history.retain(|e| e.id != 1);
    assert_eq!(ids(&mut app), [3]);

    // A task's card lists the task's own items, though the Dashboard's copy
    // of the task list leaves them out.
    let task = crate::tasks::enqueue(
        &shared,
        "Audit one",
        crate::tasks::TaskKind::Audit(vec![row(2)]),
    );
    app.dash.task = crate::dash_view::DashCard::Task(task);
    assert_eq!(ids(&mut app), [2]);
    shared.tasks.lock().retain(|t| t.id != task);
    ids(&mut app);
    assert!(app.dash.task == crate::dash_view::DashCard::Audit);
}

/// A scan's Audit items are the pages it crawled, numbered from 1 and with
/// their own phases; proxy traffic to the same site is not among them.
#[test]
fn dashboard_audit_items_of_a_scan_are_the_pages_it_crawled() {
    use webprobe_core::scan::audit_record::{AuditRecords, Phase};
    webprobe_core::scan::register_task_ops();
    let shared = net::Shared::in_memory();
    webprobe_core::tasks::set_engine_paused(&shared, true);
    let page = |id: u64, path: &str| net::HistEntry {
        id,
        host: "a.test".into(),
        port: 80,
        path: path.into(),
        audited: true,
        ..Default::default()
    };
    shared.history.push(page(1, "/browsed"));
    let mut app = App::new(shared.clone());
    let kind = crate::tasks::TaskKind::CrawlAudit {
        urls: vec!["http://a.test/".into()],
        audit_only: false,
    };
    let task = crate::tasks::enqueue(&shared, "Crawl and audit", kind);
    app.dash.task = crate::dash_view::DashCard::Task(task);
    app.dash.sub = 1;
    let ctx = egui::Context::default();
    let texts = painted_frame(&ctx, Vec::new(), &mut app, target::dashboard);
    assert!(!has_text(&texts, "/browsed"), "{texts:?}");

    // The crawl numbers its items from 1 as well.
    let mut crawled = [page(1, "/crawled"), page(2, "/found")];
    let records = AuditRecords::of(&shared);
    records.list(task, crawled.iter_mut());
    records.update(crawled[1].id, |r| r.active = Some(Phase::Stopped));
    painted_frame(&ctx, Vec::new(), &mut app, target::dashboard);
    let texts = painted_frame(&ctx, Vec::new(), &mut app, target::dashboard);
    for want in ["/crawled", "/found", "Stopped", "1", "2"] {
        assert!(has_text(&texts, want), "{want:?} painted: {texts:?}");
    }
    assert!(!has_text(&texts, "/browsed"), "{texts:?}");
    assert!(records.get(1).is_none(), "the browsed item has no phases");

    webprobe_core::tasks::cancel(&shared, task);
    webprobe_core::tasks::remove(&shared, task);
    assert!(records.items_of(task).is_none());
}

/// The Comparer lists and sorts by the start of each item, whatever its
/// size, and says its full length.
#[test]
fn comparer_lists_large_items_by_their_start() {
    let shared = net::Shared::in_memory();
    let mut app = App::new(shared);
    app.tab = Tab::Comparer;
    app.comparer
        .push_bytes(format!("bbb\n{}", "\u{e9}".repeat(5_000)).as_bytes());
    app.comparer.push_bytes(b"aaa");
    let ctx = egui::Context::default();
    let mut texts: Vec<String> = Vec::new();
    app.comparer.table1.sort_col = 3;
    app.comparer.table1.sort_asc = true;
    for _ in 0..3 {
        let raw = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1440.0, 900.0),
            )),
            ..Default::default()
        };
        let out = ctx.run_ui(raw, |ui| show(&mut app, ui));
        texts.clear();
        for cs in &out.shapes {
            if let egui::epaint::Shape::Text(t) = &cs.shape {
                texts.push(t.galley.text().to_string());
            }
        }
        out.drop_without_applying_deltas();
    }
    let first = |needle: &str| texts.iter().position(|t| t.starts_with(needle)).unwrap();
    assert!(first("aaa") < first("bbb "), "{texts:?}");
    assert!(texts.iter().any(|t| t == "10004"), "{texts:?}");
}

/// One frame of the whole Dashboard or Target tab, with every painted text
/// and where its middle is. The screen is wide enough for every Audit items
/// column.
#[cfg(test)]
fn painted_frame(
    ctx: &egui::Context,
    events: Vec<egui::Event>,
    app: &mut App,
    draw: fn(&mut App, &mut egui::Ui),
) -> Vec<(String, egui::Pos2)> {
    painted_at(egui::vec2(2600.0, 900.0), ctx, events, app, draw)
}

/// [`painted_frame`] in a window of `size`.
fn painted_at(
    size: egui::Vec2,
    ctx: &egui::Context,
    events: Vec<egui::Event>,
    app: &mut App,
    draw: fn(&mut App, &mut egui::Ui),
) -> Vec<(String, egui::Pos2)> {
    let raw = egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
        events,
        ..Default::default()
    };
    let out = ctx.run_ui(raw, |ui| draw(app, ui));
    let texts = out
        .shapes
        .iter()
        .filter_map(|cs| match &cs.shape {
            egui::epaint::Shape::Text(t) => Some((
                t.galley.text().to_string(),
                t.visual_bounding_rect().center(),
            )),
            _ => None,
        })
        .collect();
    out.drop_without_applying_deltas();
    texts
}

/// A click of `button` on the middle of the painted text `label`, then a few
/// frames for what it opened to settle. The texts of the last frame.
#[cfg(test)]
fn click_text(
    ctx: &egui::Context,
    app: &mut App,
    draw: fn(&mut App, &mut egui::Ui),
    label: &str,
    button: egui::PointerButton,
) -> Vec<(String, egui::Pos2)> {
    let texts = painted_frame(ctx, Vec::new(), app, draw);
    let at = texts
        .iter()
        .find(|(t, _)| t == label)
        .unwrap_or_else(|| panic!("{label:?} is not painted: {texts:?}"))
        .1;
    painted_frame(ctx, vec![egui::Event::PointerMoved(at)], app, draw);
    for pressed in [true, false] {
        let press = egui::Event::PointerButton {
            pos: at,
            button,
            pressed,
            modifiers: Default::default(),
        };
        painted_frame(ctx, vec![press], app, draw);
    }
    // Menus and collapsing folders animate open.
    for _ in 0..30 {
        painted_frame(ctx, Vec::new(), app, draw);
    }
    painted_frame(ctx, Vec::new(), app, draw)
}

#[cfg(test)]
fn has_text(texts: &[(String, egui::Pos2)], want: &str) -> bool {
    texts.iter().any(|(t, _)| t == want)
}

/// The Audit items table has Burp's phase, insertion point and time columns,
/// filled from the item's audit record.
#[test]
fn dashboard_audit_items_show_phases_insertion_points_and_times() {
    use webprobe_core::scan::audit_record::{AuditRecords, Phase};
    let mut app = App::new(net::Shared::in_memory());
    app.shared.history.push(net::HistEntry {
        id: 1,
        host: "a.test".into(),
        path: "/p".into(),
        audited: true,
        ..Default::default()
    });
    app.dash.task = crate::dash_view::DashCard::Audit;
    app.dash.sub = 1;
    AuditRecords::of(&app.shared).update(1, |r| {
        r.passive = Some(Phase::Done);
        r.active = Some(Phase::Done);
        r.javascript = Some(Phase::Stopped);
        r.points = (0..17).map(|n| format!("point {n}")).collect();
        r.scanned = 13;
        r.started = Some(1_000_000);
        r.ended = Some(1_000_060);
    });
    let ctx = egui::Context::default();
    painted_frame(&ctx, Vec::new(), &mut app, target::dashboard);
    let texts = painted_frame(&ctx, Vec::new(), &mut app, target::dashboard);
    let start = crate::timefmt::display_time(1_000_000);
    let end = crate::timefmt::display_time(1_000_060);
    for want in [
        "Passive phases",
        "Active phases",
        "JavaScript phases",
        "Insertion points",
        "Scanned insertion points",
        "Start time",
        "End time",
        "Stopped",
        "17",
        "13",
        start.as_str(),
        end.as_str(),
    ] {
        assert!(has_text(&texts, want), "{want:?} painted: {texts:?}");
    }
}

/// The Issues tab of a scan task has the task's issues and none of the
/// controls of the live audit and of single scans.
#[test]
fn the_issues_of_a_scan_task_come_without_the_live_audits_controls() {
    let mut app = App::new(net::Shared::in_memory());
    webprobe_core::tasks::set_engine_paused(&app.shared, true);
    let audit = crate::tasks::TaskKind::Audit(Vec::new());
    let id = crate::tasks::enqueue(&app.shared, "Audit one", audit);
    app.dash.sub = 2;
    let ctx = egui::Context::default();
    let shows = |app: &mut App, card, want: &str| {
        app.dash.task = card;
        painted_frame(&ctx, Vec::new(), app, target::dashboard);
        has_text(
            &painted_frame(&ctx, Vec::new(), app, target::dashboard),
            want,
        )
    };
    use crate::dash_view::DashCard;
    for control in ["Scan speed", "live passive scan of proxied traffic"] {
        assert!(!shows(&mut app, DashCard::Task(id), control), "{control}");
        assert!(shows(&mut app, DashCard::Audit, control), "{control}");
    }
    assert!(shows(&mut app, DashCard::Task(id), "Report issues"));
}

/// "Rename task" on a task's card opens the dialog with the task's name, and
/// Enter keeps what it holds.
#[test]
fn rename_task_on_a_card_renames_the_task() {
    let mut app = App::new(net::Shared::in_memory());
    // Held, so the runner leaves the task alone.
    webprobe_core::tasks::set_task_execution_paused(&app.shared, true);
    let id = crate::tasks::enqueue(
        &app.shared,
        "Audit one",
        crate::tasks::TaskKind::Audit(Vec::new()),
    );
    let ctx = egui::Context::default();
    painted_frame(&ctx, Vec::new(), &mut app, target::dashboard);
    click_text(
        &ctx,
        &mut app,
        target::dashboard,
        crate::theme::icon::PENCIL_SIMPLE,
        egui::PointerButton::Primary,
    );
    assert_eq!(app.dash.rename, Some((id, "Audit one".to_string())));

    app.dash.rename = Some((id, "Login pages".into()));
    for _ in 0..3 {
        painted_frame(&ctx, Vec::new(), &mut app, target::dashboard);
    }
    painted_frame(
        &ctx,
        crate::dialog::testing::key(egui::Key::Enter),
        &mut app,
        target::dashboard,
    );
    assert!(app.dash.rename.is_none(), "Enter closes the dialog");
    assert_eq!(app.shared.tasks.lock()[0].name, "Login pages");
    let texts = painted_frame(&ctx, Vec::new(), &mut app, target::dashboard);
    assert!(
        texts.iter().any(|(t, _)| t.contains("Login pages")),
        "the card shows the new name: {texts:?}"
    );
}

/// The site map's "Expand branch" opens every folder below a node, and
/// "Expand requested items" only those that lead to a requested item.
#[test]
fn site_map_expand_commands_open_the_tree() {
    let host = format!("{} http://h.test", crate::theme::icon::FOLDER);
    let folder = |name: &str| format!("{} {name}", crate::theme::icon::FOLDER);
    let file = |name: &str| format!("{} {name}", crate::theme::icon::FILE);
    for (command, unrequested_opened) in
        [("Expand branch", true), ("Expand requested items", false)]
    {
        let mut app = App::new(net::Shared::in_memory());
        app.shared.history.push(net::HistEntry {
            id: 1,
            method: "GET".into(),
            host: "h.test".into(),
            port: 80,
            path: "/a/b/page".into(),
            status: "200".into(),
            req_raw: b"GET /a/b/page HTTP/1.1\r\nHost: h.test\r\n\r\n"
                .to_vec()
                .into(),
            resp_raw: Some(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nok"
                    .to_vec()
                    .into(),
            ),
            ..Default::default()
        });
        // A link the crawl found and nothing has requested.
        app.shared
            .crawl
            .links
            .lock()
            .insert(("http://h.test".into(), "/x/linked".into()));
        let ctx = egui::Context::default();
        painted_frame(&ctx, Vec::new(), &mut app, target::target);
        let texts = painted_frame(&ctx, Vec::new(), &mut app, target::target);
        assert!(has_text(&texts, &host), "{texts:?}");
        assert!(!has_text(&texts, &folder("a/")), "the host starts closed");

        let menu = click_text(
            &ctx,
            &mut app,
            target::target,
            &host,
            egui::PointerButton::Secondary,
        );
        assert!(has_text(&menu, "Expand branch"), "{menu:?}");
        assert!(has_text(&menu, "Expand requested items"), "{menu:?}");
        click_text(
            &ctx,
            &mut app,
            target::target,
            command,
            egui::PointerButton::Primary,
        );
        // The command opens the folders; the frame after it draws them.
        painted_frame(&ctx, Vec::new(), &mut app, target::target);
        let texts = painted_frame(&ctx, Vec::new(), &mut app, target::target);
        for want in [folder("a/"), folder("b/"), file("page"), folder("x/")] {
            assert!(has_text(&texts, &want), "{command}: {want:?}: {texts:?}");
        }
        assert_eq!(
            has_text(&texts, &file("linked")),
            unrequested_opened,
            "{command}: {texts:?}"
        );
    }
}

/// The API tab (docs/specs/API-CLIENT-plan.md, phase 2).
mod api_tab_tests {
    use super::*;
    use crate::api_client::tree::{NodeKey, delete_node, import_text};
    use webprobe_core::api_client::{self as engine, EnvVariable, Environment, Item};

    /// A collection "Shop API": a folder "Auth" with a request "Login".
    fn postman(url: &str) -> String {
        serde_json::json!({
            "info": {"name": "Shop API", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
            "item": [{"name": "Auth", "item": [{"name": "Login", "request": {
                "method": "GET",
                "url": url,
                "header": [{"key": "X-Client", "value": "desk"}],
            }}]}],
        })
        .to_string()
    }

    /// An app on the API tab with that collection, and the collection's and
    /// request's ids.
    fn shop(url: &str) -> (App, String, String) {
        let shared = net::Shared::in_memory();
        import_text(&shared, &postman(url)).unwrap();
        let section = engine::current(&shared);
        let c = &section.collections[0];
        let Item::Folder(folder) = &c.items[0] else {
            panic!("a folder")
        };
        let Item::Request(request) = &folder.items[0] else {
            panic!("a request")
        };
        let ids = (c.id.clone(), request.id.clone());
        let mut app = App::new(shared);
        app.tab = Tab::Api;
        (app, ids.0, ids.1)
    }

    fn draw(app: &mut App, ctx: &egui::Context) -> Vec<(String, egui::Pos2)> {
        painted_frame(ctx, Vec::new(), app, show);
        painted_frame(ctx, Vec::new(), app, show)
    }

    fn click(app: &mut App, ctx: &egui::Context, label: &str) -> Vec<(String, egui::Pos2)> {
        click_text(ctx, app, show, label, egui::PointerButton::Primary)
    }

    #[test]
    fn the_tree_lists_an_imported_collection() {
        let (mut app, ..) = shop("https://api.test/login");
        let ctx = egui::Context::default();
        let texts = draw(&mut app, &ctx);
        for want in ["Shop API", "Auth", "Login", "Import", "New collection"] {
            assert!(has_text(&texts, want), "{want:?} painted: {texts:?}");
        }
        // A closed folder hides what it holds.
        let texts = click(&mut app, &ctx, "Auth");
        assert!(!has_text(&texts, "Login"), "{texts:?}");
    }

    #[test]
    fn opening_a_request_shows_its_fields() {
        let (mut app, ..) = shop("https://api.test/login?q=oldvalue");
        let ctx = egui::Context::default();
        let texts = click(&mut app, &ctx, "Login");
        for want in [
            "https://api.test/login?q=oldvalue",
            "Send",
            "Params",
            "oldvalue",
        ] {
            assert!(has_text(&texts, want), "{want:?} painted: {texts:?}");
        }
    }

    #[test]
    fn editing_a_param_changes_the_built_request() {
        let (mut app, ..) = shop("https://api.test/login?q=oldvalue");
        let ctx = egui::Context::default();
        click(&mut app, &ctx, "Login");
        click(&mut app, &ctx, "oldvalue");
        painted_frame(&ctx, vec![egui::Event::Text("Z".into())], &mut app, show);
        draw(&mut app, &ctx);
        let tab = &app.rops.api.tabs[0];
        assert!(tab.dirty);
        let value = tab.draft.params[0].value.clone();
        assert!(value.contains('Z'), "{value}");
        let sent = tab.prepare(&Default::default()).unwrap().raw;
        let line = format!("GET /login?q={value} HTTP/1.1\r\n");
        assert!(sent.starts_with(line.as_bytes()), "{line}");
    }

    /// #1881: an edit that was not saved to its request is saved with the
    /// project, and the request itself stays as it was.
    #[test]
    fn unsaved_edits_are_kept_with_the_project() {
        let (mut app, collection, request) = shop("https://api.test/login");
        app.rops.api.open(&app.shared, &collection, &request);
        assert!(app.rops.api.drafts().is_empty(), "nothing edited");
        app.rops.api.tabs[0].draft.method = "PATCH".into();
        app.rops.api.tabs[0].edited();
        let saved = crate::project_io::project_snapshot(&mut app);

        let mut app = App::new(net::Shared::in_memory());
        crate::project_io::apply_project(&mut app, &saved, true);
        let [tab] = &app.rops.api.tabs[..] else {
            panic!("one open request")
        };
        assert!(tab.dirty);
        assert_eq!(
            (tab.id.as_str(), tab.draft.method.as_str()),
            (request.as_str(), "PATCH")
        );
        let section = engine::current(&app.shared);
        let stored = engine::find_request(&section.collections[0].items, &request, &mut Vec::new());
        assert_eq!(stored.unwrap().method, "GET");

        // Another project opens without them.
        crate::project_io::apply_project(&mut app, &Default::default(), true);
        assert!(app.rops.api.tabs.is_empty());
    }

    #[test]
    fn raw_edits_round_trip() {
        let (mut app, collection, request) = shop("{{base}}/login?q=1");
        engine::update(&app.shared, |section| {
            section.collections[0]
                .variables
                .push(engine::Param::new("base", "https://api.test"));
            Ok::<_, std::convert::Infallible>(())
        })
        .unwrap();
        let ctx = egui::Context::default();
        draw(&mut app, &ctx);
        app.rops.api.open(&app.shared, &collection, &request);
        app.rops.api.tabs[0].sub = 4;
        draw(&mut app, &ctx);
        let tab = &mut app.rops.api.tabs[0];
        let before = tab.draft.clone();
        let shown = tab.raw.as_ref().expect("the Raw view").text.clone();
        assert!(shown.starts_with("GET /login?q=1 HTTP/1.1\r\n"), "{shown}");
        tab.raw_typed(&Default::default());
        assert_eq!(tab.draft.url, before.url);
        assert_eq!(tab.draft.params, before.params);
        assert_eq!(tab.draft.headers, before.headers);
        tab.raw.as_mut().unwrap().text = shown.replacen("/login", "/logout", 1);
        tab.raw_typed(&Default::default());
        assert_eq!(tab.draft.url, "{{base}}/logout");
        assert_eq!(tab.url, "{{base}}/logout?q=1");
        assert!(tab.dirty);
    }

    #[test]
    fn variables_resolve_from_the_selected_environment() {
        let (mut app, collection, request) = shop("{{base}}/login");
        engine::update(&app.shared, |section| {
            for (name, base) in [
                ("staging", "http://staging.test"),
                ("prod", "http://api.test"),
            ] {
                section.environments.push(Environment {
                    id: name.into(),
                    name: name.into(),
                    variables: vec![EnvVariable {
                        enabled: true,
                        name: "base".into(),
                        value: base.into(),
                        secret: false,
                    }],
                    save_secrets: false,
                });
            }
            Ok::<_, std::convert::Infallible>(())
        })
        .unwrap();
        let ctx = egui::Context::default();
        draw(&mut app, &ctx);
        app.rops.api.open(&app.shared, &collection, &request);
        draw(&mut app, &ctx);
        click(&mut app, &ctx, "No environment");
        click(&mut app, &ctx, "staging");
        let tab = &app.rops.api.tabs[0];
        assert_eq!(
            tab.prepare(&Default::default()).unwrap().host,
            "staging.test"
        );
        assert_eq!(tab.context.sources["base"].1, "environment staging");
    }

    #[test]
    fn send_shows_the_response_and_writes_a_logger_row() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut got = Vec::new();
            let mut buf = [0u8; 1024];
            while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = s.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello")
                .unwrap();
            got
        });
        let (mut app, ..) = shop(&format!("http://127.0.0.1:{port}/me"));
        // The collection's auth, which the request inherits: no header typed.
        engine::update(&app.shared, |section| {
            section.collections[0].auth = engine::Auth::Bearer {
                token: "fixture-token".into(),
            };
            Ok::<_, std::convert::Infallible>(())
        })
        .unwrap();
        let ctx = egui::Context::default();
        click(&mut app, &ctx, "Login");
        click(&mut app, &ctx, "Send");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while app.rops.api.tabs[0].send.busy() {
            assert!(std::time::Instant::now() < deadline, "no answer");
            std::thread::yield_now();
            painted_frame(&ctx, Vec::new(), &mut app, show);
        }
        let texts = draw(&mut app, &ctx);
        assert!(has_text(&texts, "200 OK"), "{texts:?}");
        let response = app.rops.api.tabs[0].send.response.as_ref().unwrap();
        assert!(response.body_bytes().ends_with(b"hello"));
        // On screen as well, at an ordinary window size and after enough
        // frames for a pane that grows by itself to have grown (#1759).
        let mut texts = Vec::new();
        for _ in 0..60 {
            texts = painted_at(egui::vec2(1400.0, 930.0), &ctx, Vec::new(), &mut app, show);
        }
        let at = |want: &str| {
            let hit = texts.iter().find(|(t, _)| t.contains(want));
            hit.unwrap_or_else(|| panic!("{want:?} painted: {texts:?}"))
                .1
        };
        assert!(at("hello").y < 900.0, "{:?}", at("hello"));
        let status = at("200 OK").y;
        assert!((380.0..620.0).contains(&status), "about half way: {status}");
        let got = String::from_utf8(server.join().unwrap()).unwrap();
        assert!(got.starts_with("GET /me HTTP/1.1\r\n"), "{got}");
        assert!(
            got.contains("Authorization: Bearer fixture-token\r\n"),
            "{got}"
        );
        assert!(
            app.log
                .store
                .lock()
                .logger
                .tools()
                .any(|tool| tool == "API")
        );
    }

    #[test]
    fn the_row_menu_sends_a_request_to_repeater() {
        let (mut app, ..) = shop("https://api.test/login");
        let ctx = egui::Context::default();
        click_text(
            &ctx,
            &mut app,
            show,
            "Login",
            egui::PointerButton::Secondary,
        );
        click(&mut app, &ctx, "Send to Repeater");
        assert!(app.shell.arrivals.contains(&Tab::Repeater));
        let tabs = app.shared.repeaters.lock();
        let last = tabs.last().unwrap();
        assert!(
            last.request.starts_with("GET /login HTTP/1.1"),
            "{}",
            last.request
        );
        assert_eq!(last.host, "api.test");
    }

    #[test]
    fn a_deleted_request_comes_back_with_undo() {
        let (mut app, collection, _) = shop("https://api.test/login");
        let key = NodeKey {
            collection,
            path: vec![0, 0],
        };
        let count =
            |app: &App| engine::counts(&engine::current(&app.shared).collections[0].items).1;
        delete_node(&app.shared, &mut app.shell.toasts, &key);
        assert_eq!(count(&app), 0);
        assert!(app.shell.toasts.press_action("api_tree_delete"));
        crate::api_client::poll_undo(&app.shared, &mut app.shell.toasts);
        assert_eq!(count(&app), 1);
    }

    #[test]
    fn a_history_item_is_saved_into_a_collection() {
        let shared = net::Shared::in_memory();
        let e = net::HistEntry {
            host: "api.test".into(),
            port: 443,
            https: true,
            req_raw: b"GET /items?page=2 HTTP/1.1\r\nHost: api.test\r\n\r\n"
                .to_vec()
                .into(),
            ..Default::default()
        };
        crate::api_client::save_history(&shared, None, &e);
        let section = engine::current(&shared);
        let Item::Request(r) = &section.collections[0].items[0] else {
            panic!("a request")
        };
        assert_eq!(r.url, "https://api.test/items");
        assert_eq!(r.params[0].name, "page");
    }

    #[test]
    fn a_large_collection_draws_only_the_rows_in_view() {
        let shared = net::Shared::in_memory();
        super::super::frame_cost::add_requests(&shared, 2_000);
        let mut app = App::new(shared);
        app.tab = Tab::Api;
        let ctx = egui::Context::default();
        let texts = draw(&mut app, &ctx);
        let rows = texts
            .iter()
            .filter(|(t, _)| t.starts_with("request "))
            .count();
        assert!(rows > 0 && rows < 100, "{rows} rows painted");
    }

    /// Settings > Appearance, "Title bar actions": the user's buttons run
    /// their command, end inside the bar, and those without room are in the
    /// menu at its end.
    #[test]
    fn title_bar_actions_run_and_stay_inside_the_bar() {
        let mut app = App::new(net::Shared::in_memory());
        let ctx = egui::Context::default();
        let label = "Toggle interception on/off";
        assert!(!has_text(&draw(&mut app, &ctx), label));
        let choose = |ids: &[&str]| {
            crate::ui_prefs::update(|p| {
                p.layout.title_actions = ids.iter().map(ToString::to_string).collect();
            });
        };
        choose(&["toggle_proxy_interception", "-", "no_such_command"]);
        let was = app.shared.intercept.on.load(Ordering::SeqCst);
        click_text(&ctx, &mut app, show, label, egui::PointerButton::Primary);
        assert_ne!(app.shared.intercept.on.load(Ordering::SeqCst), was);

        choose(&["toggle_proxy_interception"; 20]);
        let texts = draw(&mut app, &ctx);
        let drawn = texts.iter().filter(|(t, _)| t == label).count();
        assert!(drawn < 20, "{drawn} drawn");
        let help = texts.iter().find(|(t, _)| t == "Help").expect("menus").1;
        let more = (texts.iter())
            .find(|(t, at)| t == "\u{bb}" && at.y < 30.0)
            .expect("the menu for the rest");
        assert!(more.1.x > help.x);
        choose(&[]);
    }

    #[test]
    fn the_api_tab_can_be_hidden() {
        let mut app = App::new(net::Shared::in_memory());
        let ctx = egui::Context::default();
        assert!(has_text(&draw(&mut app, &ctx), "API"));
        let before = crate::ui_prefs::get();
        let mut hidden = before.clone();
        hidden.hidden_tabs.push("API".into());
        crate::ui_prefs::set(hidden);
        let texts = draw(&mut app, &ctx);
        crate::ui_prefs::set(before);
        assert!(!has_text(&texts, "API"), "{texts:?}");
    }
}

/// The API tab's coverage columns and Runner view (phases 4 and 5).
mod api_runner_tests {
    use super::*;
    use std::io::{Read, Write};
    use webprobe_core::api_client::{self as engine, Item, Reached};

    fn shop(url: &str) -> (App, String, String) {
        let shared = net::Shared::in_memory();
        let doc = serde_json::json!({
            "info": {"name": "Shop API", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
            "item": [{"name": "Me", "request": {"method": "GET", "url": url}}],
        });
        crate::api_client::tree::import_text(&shared, &doc.to_string()).unwrap();
        let section = engine::current(&shared);
        let c = &section.collections[0];
        let Item::Request(request) = &c.items[0] else {
            panic!("a request")
        };
        let ids = (c.id.clone(), request.id.clone());
        let mut app = App::new(shared);
        app.tab = Tab::Api;
        (app, ids.0, ids.1)
    }

    fn draw(app: &mut App, ctx: &egui::Context) -> Vec<(String, egui::Pos2)> {
        painted_frame(ctx, Vec::new(), app, show);
        painted_frame(ctx, Vec::new(), app, show)
    }

    #[test]
    fn the_tree_has_coverage_columns_that_follow_what_was_done() {
        let (mut app, collection, request) = shop("https://api.test/me");
        let ctx = egui::Context::default();
        let marks =
            |texts: &[(String, egui::Pos2)]| texts.iter().filter(|(t, _)| t == "\u{2714}").count();
        let texts = draw(&mut app, &ctx);
        for want in ["Sent", "Scanned", "Matrix"] {
            assert!(has_text(&texts, want), "{want:?} painted: {texts:?}");
        }
        assert_eq!(marks(&texts), 0);
        engine::mark(&app.shared, &collection, &[request], Reached::Scanned);
        assert_eq!(marks(&draw(&mut app, &ctx)), 2, "sent and scanned");
    }

    #[test]
    fn a_run_fills_the_runner_table() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/me", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf);
            s.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .unwrap();
        });
        let (mut app, collection, _) = shop(&url);
        let ctx = egui::Context::default();
        app.rops.api.runner.choose(&collection, "");
        let texts = draw(&mut app, &ctx);
        for want in ["Runner", "Run", "Scan", "No results yet."] {
            assert!(has_text(&texts, want), "{want:?} painted: {texts:?}");
        }
        crate::api_client::runner::start_run(&mut app.rops.api, &app.shared);
        server.join().unwrap();
        let started = std::time::Instant::now();
        while engine::last_run(&app.shared).rows.is_empty() || engine::run_is_going(&app.shared) {
            assert!(started.elapsed() < std::time::Duration::from_secs(10));
            std::thread::yield_now();
        }
        let texts = draw(&mut app, &ctx);
        assert_eq!(app.rops.api.runner.line_count(), 1);
        assert!(has_text(&texts, "204"), "{texts:?}");
    }
}

/// The API tab's further request kinds and windows.
mod api_more_tests {
    use super::*;
    use crate::api_client::tree::import_text;
    use webprobe_core::api_client::{self as engine, Auth, Body, Item};

    /// An app on the API tab with `text` imported and its first request open.
    fn opened(text: &str, change: impl FnOnce(&mut engine::SavedRequest)) -> (App, String) {
        let shared = net::Shared::in_memory();
        import_text(&shared, text).unwrap();
        let id = engine::update(&shared, |section| {
            let c = &mut section.collections[0];
            let Item::Request(r) = &mut c.items[0] else {
                return Err(());
            };
            change(r);
            Ok((c.id.clone(), r.id.clone()))
        })
        .unwrap();
        let mut app = App::new(shared);
        app.tab = Tab::Api;
        app.rops.api.open(&app.shared, &id.0, &id.1);
        (app, id.0)
    }

    fn draw(app: &mut App, ctx: &egui::Context) -> Vec<(String, egui::Pos2)> {
        painted_frame(ctx, Vec::new(), app, show);
        painted_frame(ctx, Vec::new(), app, show)
    }

    #[test]
    fn a_pasted_curl_command_is_imported_and_shown_as_code() {
        let (mut app, _) = opened("curl https://api.test/pasted -H 'X-A: 1'", |_| {});
        let ctx = egui::Context::default();
        let texts = draw(&mut app, &ctx);
        for want in ["Imported from curl", "Paste", "Code", "Send"] {
            assert!(has_text(&texts, want), "{want:?} painted: {texts:?}");
        }
        click_text(&ctx, &mut app, show, "Code", egui::PointerButton::Primary);
        let texts = draw(&mut app, &ctx);
        for want in [
            "Code snippet",
            "Python requests",
            "Include secret values",
            "Copy",
        ] {
            assert!(has_text(&texts, want), "{want:?} painted: {texts:?}");
        }
    }

    #[test]
    fn a_websocket_request_offers_connect_and_its_messages() {
        let (mut app, _) = opened("curl https://api.test/chat", |r| {
            r.raw = None;
            r.url = "wss://api.test/chat".into();
            r.messages = vec!["hello-message".into()];
        });
        let ctx = egui::Context::default();
        draw(&mut app, &ctx);
        click_text(
            &ctx,
            &mut app,
            show,
            "Messages",
            egui::PointerButton::Primary,
        );
        let texts = draw(&mut app, &ctx);
        for want in [
            "Connect",
            "Add message",
            "hello-message",
            "Not connected, 0 lines",
        ] {
            assert!(has_text(&texts, want), "{want:?} painted: {texts:?}");
        }
    }

    #[test]
    fn oauth_offers_a_token_and_graphql_its_schema() {
        let (mut app, _) = opened("curl https://api.test/graphql", |r| {
            r.raw = None;
            r.auth = Auth::OAuth2(Box::default());
            r.body = Body::GraphQl {
                query: "{ me }".into(),
                variables: String::new(),
                operation_name: String::new(),
            };
        });
        let ctx = egui::Context::default();
        draw(&mut app, &ctx);
        app.rops.api.tabs[0].sub = 1;
        let texts = draw(&mut app, &ctx);
        for want in ["Grant type", "Access Token URL", "Get new access token"] {
            assert!(has_text(&texts, want), "{want:?} painted: {texts:?}");
        }
        app.rops.api.tabs[0].sub = 3;
        let texts = draw(&mut app, &ctx);
        for want in ["Operation name", "Fetch schema"] {
            assert!(has_text(&texts, want), "{want:?} painted: {texts:?}");
        }
    }

    #[test]
    fn a_fetched_schema_is_searched_and_the_operation_written_out() {
        let (mut app, _) = opened("curl https://api.test/graphql", |r| {
            r.raw = None;
            r.body = Body::GraphQl {
                query: String::new(),
                variables: String::new(),
                operation_name: String::new(),
            };
        });
        let schema = serde_json::json!({"__schema": {"queryType": {"name": "Query"}, "types": [
            {"kind": "OBJECT", "name": "Query", "fields": [
                {"name": "viewer", "args": [], "type": {"kind": "SCALAR", "name": "String"}}]}]}});
        let schema =
            webprobe_core::graphql::Schema::from_json(schema.to_string().as_bytes()).unwrap();
        let ctx = egui::Context::default();
        draw(&mut app, &ctx);
        app.rops.api.tabs[0].sub = 3;
        app.rops.api.tabs[0].schema.set(schema);
        draw(&mut app, &ctx);
        click_text(
            &ctx,
            &mut app,
            show,
            "Find an operation",
            egui::PointerButton::Primary,
        );
        painted_frame(&ctx, vec![egui::Event::Text("view".into())], &mut app, show);
        draw(&mut app, &ctx);
        click_text(
            &ctx,
            &mut app,
            show,
            "query viewer(): String",
            egui::PointerButton::Primary,
        );
        let Body::GraphQl {
            operation_name,
            query,
            ..
        } = &app.rops.api.tabs[0].draft.body
        else {
            panic!("a GraphQL body")
        };
        assert_eq!(operation_name, "viewer");
        assert!(query.starts_with("query viewer"), "{query}");
    }

    #[test]
    fn a_new_definition_is_compared_with_the_collection() {
        let (mut app, collection) = opened("curl https://api.test/old", |_| {});
        let new = "curl https://api.test/new";
        app.rops
            .api
            .dialogs
            .show_diff(&app.shared, &collection, new)
            .unwrap();
        let ctx = egui::Context::default();
        let texts = draw(&mut app, &ctx);
        for want in ["Added: GET /new", "Removed: GET /old"] {
            assert!(
                texts.iter().any(|(t, _)| t.starts_with(want)),
                "{want:?} painted: {texts:?}"
            );
        }
    }
}

/// Repeater's "Paste text from file", "Save selected text to file" and
/// "Insert Collaborator payload".
mod repeater_editor_file_tests {
    use super::*;
    use crate::repeater_ops::{RepAction, apply_action, paste_file};
    use webprobe_core::tool_settings::{self, ToolSettings};

    const TAB: u64 = 1;

    /// An app with one Repeater tab holding `request`.
    fn repeater(request: &str) -> App {
        let mut app = App::new(net::Shared::in_memory());
        let tab = crate::repeater_ops::new_tab(TAB, "h.test", 80, false, request.into());
        // In place of the empty tab a new app opens with, which has id 1 too.
        *app.shared.repeaters.lock() = vec![tab];
        app.repeater.sel = 0;
        app
    }

    fn request(app: &App) -> String {
        app.shared.repeaters.lock()[0].request.clone()
    }

    /// A new folder for one test's files.
    fn fresh_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("wp-editor-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_pasted_file_replaces_the_selection_or_goes_in_at_the_cursor() {
        let dir = fresh_dir("paste");
        let file = dir.join("value.txt");
        std::fs::write(&file, "new").unwrap();

        let mut app = repeater("GET /old HTTP/1.1");
        app.repeater.req_pane.sel = Some((5, 8));
        assert_eq!(paste_file(&mut app, TAB, &file), None);
        assert_eq!(request(&app), "GET /new HTTP/1.1");

        app.repeater.req_pane.sel = Some((4, 4));
        assert_eq!(paste_file(&mut app, TAB, &file), None);
        assert_eq!(request(&app), "GET new/new HTTP/1.1");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_file_that_is_too_large_or_not_text_is_refused_and_says_why() {
        let dir = fresh_dir("refused");
        let large = dir.join("large.txt");
        // Two-byte characters after one byte: the limit cuts through one.
        let text = format!(
            "a{}",
            "é".repeat(crate::repeater_ops::PASTE_LIMIT as usize / 2)
        );
        std::fs::write(&large, text).unwrap();
        let binary = dir.join("binary.bin");
        std::fs::write(&binary, [0xff, 0xfe, 0x00]).unwrap();

        let mut app = repeater("GET / HTTP/1.1");
        for (file, why) in [
            (&large, "the file is larger than 2 MB"),
            (&binary, "the file is not UTF-8 text"),
        ] {
            let said = paste_file(&mut app, TAB, file);
            let want = format!("Could not paste {}: {why}", file.display());
            assert_eq!(said, Some(want));
            assert_eq!(request(&app), "GET / HTTP/1.1");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The tab a new app opens with has no host yet; its editor takes text.
    #[test]
    fn a_tab_without_a_target_takes_the_editor_commands() {
        let mut app = App::new(net::Shared::in_memory());
        let ctx = egui::Context::default();
        apply_action(&mut app, &ctx, RepAction::InsertCollaboratorPayload);
        assert!(app.collab_state.lock().latest_payload().is_some());
        assert!(!request(&app).is_empty());
        apply_action(&mut app, &ctx, RepAction::PasteFromFile);
        assert!(crate::file_chooser::is_open(
            &ctx,
            &[crate::repeater_ops::PASTE_CHOOSER]
        ));
    }

    #[test]
    fn paste_text_from_file_opens_the_file_chooser() {
        let mut app = repeater("GET / HTTP/1.1");
        let ctx = egui::Context::default();
        apply_action(&mut app, &ctx, RepAction::PasteFromFile);
        assert!(crate::file_chooser::is_open(
            &ctx,
            &[crate::repeater_ops::PASTE_CHOOSER]
        ));
    }

    #[test]
    fn save_selected_text_writes_the_selected_bytes() {
        let _queue = crate::save_as::TEST_ASKED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut app = repeater("GET /é?q=1 HTTP/1.1");
        // Characters, not bytes: the é before the end counts once.
        app.repeater.req_pane.sel = Some((4, 10));
        apply_action(
            &mut app,
            &egui::Context::default(),
            RepAction::SaveSelection,
        );
        let files = crate::save_as::take_asked();
        assert_eq!(
            files,
            [("selection.txt".to_string(), "/é?q=1".as_bytes().to_vec())]
        );

        let dir = fresh_dir("save");
        let chosen = dir.join("chosen.txt");
        crate::save_as::write_all(&chosen, &files);
        assert_eq!(std::fs::read(&chosen).unwrap(), "/é?q=1".as_bytes());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The request menu as Repeater draws it, running what is picked.
    fn menu(app: &mut App, ui: &mut egui::Ui) {
        let collaborator = !tool_settings::get(&app.shared).collaborator_off;
        if let Some(action) =
            crate::repeater_ops::request_menu(ui, &mut app.rops, false, None, false, collaborator)
        {
            let ctx = ui.ctx().clone();
            crate::ui::run_repeater_action(app, &ctx, action);
        }
    }

    const INSERT: &str = "Insert Collaborator payload";

    #[test]
    fn the_collaborator_payload_host_goes_in_at_the_cursor() {
        let mut app = repeater("GET /?u= HTTP/1.1");
        app.repeater.req_pane.sel = Some((8, 8));
        let ctx = egui::Context::default();
        painted_frame(&ctx, Vec::new(), &mut app, menu);
        click_text(&ctx, &mut app, menu, INSERT, egui::PointerButton::Primary);
        let host = app
            .collab_state
            .lock()
            .latest_payload()
            .expect("a payload was made")
            .dns_name
            .clone();
        assert_eq!(request(&app), format!("GET /?u={host} HTTP/1.1"));
    }

    #[test]
    fn with_collaborator_switched_off_the_entry_is_disabled_and_says_why() {
        let mut app = repeater("GET / HTTP/1.1");
        tool_settings::set(
            &app.shared,
            ToolSettings {
                collaborator_off: true,
                ..Default::default()
            },
        );
        let ctx = egui::Context::default();
        ctx.all_styles_mut(|s| {
            s.interaction.tooltip_delay = 0.0;
            s.interaction.show_tooltips_only_when_still = false;
        });
        painted_frame(&ctx, Vec::new(), &mut app, menu);
        // Hovered, not clicked: egui keeps a tooltip back after a click.
        let mut texts = painted_frame(&ctx, Vec::new(), &mut app, menu);
        let at = texts.iter().find(|(t, _)| t == INSERT).expect("listed").1;
        painted_frame(&ctx, vec![egui::Event::PointerMoved(at)], &mut app, menu);
        for _ in 0..30 {
            texts = painted_frame(&ctx, Vec::new(), &mut app, menu);
        }
        assert!(
            has_text(&texts, crate::repeater_ops::COLLABORATOR_OFF),
            "{texts:?}"
        );
        click_text(&ctx, &mut app, menu, INSERT, egui::PointerButton::Primary);
        assert_eq!(request(&app), "GET / HTTP/1.1");
        assert!(app.collab_state.lock().latest_payload().is_none());
    }
}

/// The site map's node menu and the second site map window.
mod site_map_window_tests {
    use super::*;
    use crate::theme::icon;

    fn item(app: &App, id: u64, host: &str, path: &str) {
        app.shared.history.push(net::HistEntry {
            id,
            method: "GET".into(),
            host: host.into(),
            port: 80,
            path: path.into(),
            status: "200".into(),
            req_raw: format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n")
                .into_bytes()
                .into(),
            ..Default::default()
        });
    }

    /// Only the second window (and the notes window, which is closed).
    fn window(app: &mut App, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        target::site_map_windows(app, &ctx);
    }

    fn draw(
        app: &mut App,
        ctx: &egui::Context,
        what: fn(&mut App, &mut egui::Ui),
    ) -> Vec<(String, egui::Pos2)> {
        for _ in 0..3 {
            painted_frame(ctx, Vec::new(), app, what);
        }
        painted_frame(ctx, Vec::new(), app, what)
    }

    /// "Expand branch" on the node `label` of the tree `what` draws.
    fn expand(
        app: &mut App,
        ctx: &egui::Context,
        what: fn(&mut App, &mut egui::Ui),
        label: &str,
    ) -> Vec<(String, egui::Pos2)> {
        draw(app, ctx, what);
        click_text(ctx, app, what, label, egui::PointerButton::Secondary);
        click_text(
            ctx,
            app,
            what,
            "Expand branch",
            egui::PointerButton::Primary,
        );
        draw(app, ctx, what)
    }

    #[test]
    fn expand_branch_opens_folders_only_in_the_tree_it_was_picked_in() {
        let host = format!("{} http://h.test", icon::FOLDER);
        let folder = format!("{} a/", icon::FOLDER);
        for (from, other) in [
            (window as fn(&mut App, &mut egui::Ui), target::target as _),
            (target::target as _, window as fn(&mut App, &mut egui::Ui)),
        ] {
            let mut app = App::new(net::Shared::in_memory());
            item(&app, 1, "h.test", "/a/b/page");
            app.target.open_window();
            let ctx = egui::Context::default();
            let texts = expand(&mut app, &ctx, from, &host);
            assert!(has_text(&texts, &folder), "{texts:?}");
            let texts = draw(&mut app, &ctx, other);
            assert!(has_text(&texts, &host), "{texts:?}");
            assert!(!has_text(&texts, &folder), "{texts:?}");
        }
    }

    #[test]
    fn the_second_windows_search_filters_its_tree() {
        let host = |name: &str| format!("{} http://{name}", icon::FOLDER);
        let mut app = App::new(net::Shared::in_memory());
        item(&app, 1, "h.test", "/keep/alpha");
        item(&app, 2, "h.test", "/drop/beta");
        item(&app, 3, "api.test", "/other");
        app.target.open_window();
        app.target.window.as_mut().unwrap().filter = " ALPHA ".into();
        let ctx = egui::Context::default();
        let texts = expand(&mut app, &ctx, window, &host("h.test"));
        assert!(
            has_text(&texts, &format!("{} alpha", icon::FILE)),
            "{texts:?}"
        );
        assert!(!has_text(&texts, &host("api.test")), "{texts:?}");
        assert!(
            !has_text(&texts, &format!("{} drop/", icon::FOLDER)),
            "{texts:?}"
        );

        app.target.window.as_mut().unwrap().filter.clear();
        let texts = draw(&mut app, &ctx, window);
        assert!(has_text(&texts, &host("api.test")), "{texts:?}");
        assert!(
            has_text(&texts, &format!("{} drop/", icon::FOLDER)),
            "{texts:?}"
        );
    }

    /// The menu of a host node with something under it.
    fn host_menu(app: &mut App, ui: &mut egui::Ui) {
        let mut node = crate::site_map::MapNode::default();
        node.insert("/page", true);
        crate::engagement::site_map_menu(
            ui,
            app,
            "http://h.test",
            "",
            Some(&node),
            crate::engagement::folder_id,
        );
    }

    /// The menu asks which item it is for on every frame; the rows are gone
    /// through again only when they changed.
    #[test]
    fn an_open_node_menu_looks_its_item_up_once() {
        fn page_menu(app: &mut App, ui: &mut egui::Ui) {
            let ids = crate::engagement::folder_id;
            crate::engagement::site_map_menu(ui, app, "http://h.test", "/page", None, ids);
        }
        let row = |id: u64, answered: bool| net::HistEntry {
            id,
            host: "h.test".into(),
            port: 80,
            path: "/page".into(),
            resp_raw: answered.then(|| b"HTTP/1.1 200 OK\r\n\r\n".to_vec().into()),
            ..Default::default()
        };
        let mut app = App::new(net::Shared::in_memory());
        app.shared.history.push(row(1, false));
        let ctx = egui::Context::default();
        draw(&mut app, &ctx, page_menu);
        let looked = app.target.menu_latest.rebuilds();
        assert!(looked > 0 && app.target.menu_latest.is_none());
        draw(&mut app, &ctx, page_menu);
        assert_eq!(app.target.menu_latest.rebuilds(), looked);
        app.shared.history.push(row(2, true));
        draw(&mut app, &ctx, page_menu);
        let latest = app.target.menu_latest.as_ref().map(|e| e.id);
        assert_eq!(latest, Some(2));
        assert_eq!(app.target.menu_latest.rebuilds(), looked + 1);
    }

    /// Burp 2026.11.3, Target > Site map, "context menu on tree", with
    /// WebProbe's "Issues" and "Copy URL(s) in this branch" beside their kin.
    #[test]
    fn the_tree_menu_holds_burps_entries_in_burps_order() {
        let mut app = App::new(net::Shared::in_memory());
        let mut texts = draw(&mut app, &egui::Context::default(), host_menu);
        texts.sort_by(|a, b| a.1.y.total_cmp(&b.1.y));
        // Without the location header and the submenu arrows.
        let entries: Vec<&str> = texts
            .iter()
            .map(|(t, _)| t.as_str())
            .filter(|t| !t.starts_with("http://") && t.chars().any(char::is_alphabetic))
            .collect();
        assert_eq!(
            entries,
            [
                "Add to scope",
                "Remove from scope",
                "Expand branch",
                "Expand requested items",
                "Scan",
                "Passively scan this host",
                "Actively scan this host",
                "Send to Authorization",
                "Engagement tools",
                "Issues",
                "Delete item",
                "Copy URL",
                "Copy URLs in this host",
                "Copy URLs in this branch",
                "Copy links in this host",
                "Save items",
                "Compare site maps",
                "View",
                "Show new site map window",
                "Site map documentation",
            ]
        );
    }

    /// Only what the node holds, and only what is in scope is sent.
    #[test]
    fn send_to_authorization_tests_what_the_node_holds() {
        use webprobe_core::authz;
        let mut app = App::new(net::Shared::in_memory());
        item(&app, 1, "h.test", "/one");
        item(&app, 2, "h.test", "/two");
        item(&app, 3, "api.test", "/elsewhere");
        let ctx = egui::Context::default();
        draw(&mut app, &ctx, host_menu);
        click_text(
            &ctx,
            &mut app,
            host_menu,
            "Send to Authorization",
            egui::PointerButton::Primary,
        );
        crate::item_commands::settle(&mut app);
        assert!(app.tab == crate::ui::Tab::Target);
        assert_eq!(app.target.sub, crate::authz_view::SUB_TAB);
        let end = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while authz::progress(&app.shared).running {
            assert!(std::time::Instant::now() < end);
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let rows = authz::current(&app.shared).rows.clone();
        let urls: Vec<&str> = rows.iter().map(|r| r.url.as_str()).collect();
        assert_eq!(urls.len(), 2, "{urls:?}");
        assert!(urls.iter().all(|u| u.contains("h.test/")), "{urls:?}");
        assert!(rows.iter().all(|r| r.note == "out of scope"));
    }

    #[test]
    fn save_items_saves_each_item_of_the_node_under_its_own_name() {
        let _queue = crate::save_as::TEST_ASKED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut app = App::new(net::Shared::in_memory());
        item(&app, 1, "h.test", "/one");
        item(&app, 2, "h.test", "/two");
        item(&app, 3, "api.test", "/elsewhere");
        let ctx = egui::Context::default();
        draw(&mut app, &ctx, host_menu);
        click_text(
            &ctx,
            &mut app,
            host_menu,
            "Save items",
            egui::PointerButton::Primary,
        );
        crate::item_commands::settle(&mut app);
        let files = crate::save_as::take_asked();
        let names: Vec<&str> = files.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["item-1.http", "item-2.http"]);
        assert!(files[0].1.starts_with(b"GET /one HTTP/1.1"));
    }
}

#[cfg(test)]
mod jwt_tab_tests {
    use crate::msgpane::{PaneState, editable_pane, message_pane};
    use eframe::egui;

    const ALICE: &str = concat!(
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
        ".",
        "eyJzdWIiOiJhbGljZSIsImFkbWluIjpmYWxzZX0",
        ".",
        "p5Mus55cZcSzfRV3lM0GbOiQTAx1egOxVPXF1CIlARY"
    );

    fn frame(
        ctx: &egui::Context,
        events: Vec<egui::Event>,
        draw: &mut dyn FnMut(&mut egui::Ui),
    ) -> Vec<(String, egui::Pos2)> {
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(900.0, 1600.0));
        let raw = egui::RawInput {
            screen_rect: Some(screen),
            events,
            ..Default::default()
        };
        let out = ctx.run_ui(raw, |ui| {
            egui::CentralPanel::default().show(ui, |ui| draw(ui));
        });
        let texts = out
            .shapes
            .iter()
            .filter_map(|cs| match &cs.shape {
                egui::epaint::Shape::Text(t) => Some((
                    t.galley.text().to_string(),
                    egui::Rect::from_min_size(t.pos, t.galley.size()).center(),
                )),
                _ => None,
            })
            .collect();
        out.drop_without_applying_deltas();
        texts
    }

    fn click(
        ctx: &egui::Context,
        label: &str,
        draw: &mut dyn FnMut(&mut egui::Ui),
    ) -> Vec<(String, egui::Pos2)> {
        let texts = frame(ctx, Vec::new(), draw);
        let at = texts
            .iter()
            .find(|(t, _)| t == label)
            .unwrap_or_else(|| panic!("{label:?} is not painted: {texts:?}"))
            .1;
        frame(ctx, vec![egui::Event::PointerMoved(at)], draw);
        for pressed in [true, false] {
            let press = egui::Event::PointerButton {
                pos: at,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: Default::default(),
            };
            frame(ctx, vec![press], draw);
        }
        frame(ctx, Vec::new(), draw)
    }

    fn painted(texts: &[(String, egui::Pos2)], part: &str) -> bool {
        texts.iter().any(|(t, _)| t.contains(part))
    }

    fn request() -> String {
        format!("GET / HTTP/1.1\r\nHost: h.test\r\nAuthorization: Bearer {ALICE}\r\n\r\n")
    }

    #[test]
    fn the_tab_is_offered_only_for_a_message_that_holds_a_token() {
        let ctx = egui::Context::default();
        let mut st = PaneState {
            view: 1,
            ..Default::default()
        };
        let plain = b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n".to_vec();
        let with = request().into_bytes();
        let texts = frame(&ctx, Vec::new(), &mut |ui| {
            message_pane(ui, "jwt", "Request", Some(&plain), &mut st, false, 1500.0);
        });
        assert!(!painted(&texts, "JSON Web Token"), "{texts:?}");
        let mut draw = |ui: &mut egui::Ui| {
            message_pane(ui, "jwt", "Request", Some(&with), &mut st, false, 1500.0);
        };
        let texts = click(&ctx, "JSON Web Token", &mut draw);
        assert!(painted(&texts, "alice"), "{texts:?}");
        assert!(painted(&texts, "Authorization bearer"), "{texts:?}");
        assert!(painted(&texts, "read-only"), "{texts:?}");
    }

    #[test]
    fn applying_from_the_tab_writes_the_token_back_and_leaves_an_unchanged_one() {
        let ctx = egui::Context::default();
        crate::jwt_tab::publish(&ctx, &webprobe_core::net::Shared::in_memory());
        let mut st = PaneState {
            view: 1,
            ..Default::default()
        };
        let mut text = request();
        let mut draw = |ui: &mut egui::Ui| {
            editable_pane(ui, "jwt", "Request", &mut text, &mut st, 1500.0);
        };
        click(&ctx, "JSON Web Token", &mut draw);
        let texts = click(&ctx, "Apply to message", &mut draw);
        assert!(painted(&texts, "unchanged"), "{texts:?}");
        click(&ctx, "None algorithm", &mut draw);
        click(&ctx, "Apply to message", &mut draw);
        assert!(text.starts_with("GET / HTTP/1.1\r\nHost: h.test\r\nAuthorization: Bearer "));
        let found = webprobe_core::jwt_editor::find(text.as_bytes());
        assert_eq!(found.len(), 1, "{text}");
        assert_eq!(found[0].jwt.alg(), "none");
        assert_eq!(found[0].jwt.signature_b64, "");
    }

    /// The token of RFC 7516 appendix A.3, its key (base64url) and plaintext.
    fn rfc_7516_a3() -> (String, String, String) {
        let all: serde_json::Value =
            serde_json::from_str(include_str!("../../support/src/jwe_rfc_vectors.json")).unwrap();
        let case = &all["rfc7516_a"][2];
        let text = |v: &serde_json::Value| v.as_str().unwrap().to_string();
        (
            text(&case["compact"]),
            text(&case["jwk"]["k"]),
            text(&case["plaintext"]),
        )
    }

    #[test]
    fn an_encrypted_token_is_decrypted_with_a_stored_key_and_encrypted_again() {
        use webprobe_core::jwt_editor::{self as editor, With};
        let (token, key, plaintext) = rfc_7516_a3();
        let shared = webprobe_core::net::Shared::in_memory();
        let store = webprobe_core::jwt_keys::store(&shared);
        let id = store.add("wrap", &key, true, true).unwrap();
        let secret = store.all().find(&id).unwrap().secret().unwrap();
        let ctx = egui::Context::default();
        crate::jwt_tab::publish(&ctx, &shared);
        let mut st = PaneState {
            view: 1,
            ..Default::default()
        };
        let mut text = format!("GET / HTTP/1.1\r\nHost: h.test\r\nCookie: s={token}\r\n\r\n");
        let mut draw = |ui: &mut egui::Ui| {
            editable_pane(ui, "jwe", "Request", &mut text, &mut st, 1500.0);
        };
        let texts = click(&ctx, "JSON Web Token", &mut draw);
        assert!(
            painted(&texts, "cookie s (A128KW, A128CBC-HS256)"),
            "{texts:?}"
        );
        assert!(
            painted(&texts, "A128KW takes a shared key of 16 bytes"),
            "{texts:?}"
        );
        assert!(!painted(&texts, &plaintext), "{texts:?}");
        let texts = click(&ctx, "Decrypt", &mut draw);
        assert!(painted(&texts, &plaintext), "{texts:?}");
        assert!(painted(&texts, "Decrypted."), "{texts:?}");
        let texts = click(&ctx, "Encrypt and apply to message", &mut draw);
        assert!(painted(&texts, "Written into the message."), "{texts:?}");
        let found = editor::find(text.as_bytes());
        assert_eq!(found.len(), 1, "{text}");
        let jwe = found[0]
            .jwe
            .as_ref()
            .expect("an encrypted token was written");
        assert_ne!(jwe.raw, token, "a new token, with a new content key");
        assert_eq!(
            editor::decrypt(jwe, With::Secret(&secret)).unwrap(),
            plaintext.as_bytes()
        );
    }

    #[test]
    fn a_signed_token_is_wrapped_with_a_stored_key_and_keys_say_where_they_are_kept() {
        use webprobe_core::jwt_editor::{self as editor, With};
        let shared = webprobe_core::net::Shared::in_memory();
        let store = webprobe_core::jwt_keys::store(&shared);
        let id = store.generate("enc", "EC P-256").unwrap();
        let old = store
            .update(|k| k.add("team", "s3cret", true, false))
            .unwrap();
        let ctx = egui::Context::default();
        // A section is open at once, not over several frames.
        ctx.global_style_mut(|style| style.animation_time = 0.0);
        crate::jwt_tab::publish(&ctx, &shared);
        let mut st = PaneState {
            view: 1,
            ..Default::default()
        };
        let mut text = request();
        let mut draw = |ui: &mut egui::Ui| {
            editable_pane(ui, "jwt", "Request", &mut text, &mut st, 1500.0);
        };
        click(&ctx, "JSON Web Token", &mut draw);
        let texts = click(&ctx, "Keys", &mut draw);
        assert!(painted(&texts, "enc (EC P-256)"), "{texts:?}");
        assert!(
            painted(&texts, "team (secret, in the project file)"),
            "{texts:?}"
        );
        assert!(painted(&texts, "kept for this session only"), "{texts:?}");
        let texts = click(&ctx, "Move to my keys", &mut draw);
        assert!(painted(&texts, "team (secret)"), "{texts:?}");
        assert!(store.keys().is_empty(), "the project's section is empty");
        assert_eq!(
            store.all().home(&old),
            Some(webprobe_core::jwt_keys::Home::User)
        );

        click(&ctx, "Encrypt (JWE)", &mut draw);
        click(&ctx, "Encrypt and apply to message", &mut draw);
        let found = editor::find(text.as_bytes());
        assert_eq!(found.len(), 1, "{text}");
        let jwe = found[0]
            .jwe
            .as_ref()
            .expect("an encrypted token was written");
        assert_eq!(jwe.header().unwrap()["cty"], "JWT");
        let key = store.all().find(&id).unwrap().asymmetric().unwrap();
        assert_eq!(
            editor::decrypt(jwe, With::Key(&key)).unwrap(),
            ALICE.as_bytes()
        );
    }
}

/// The API tab's split, environments editor, send history and dragging.
mod api_tab_layout_tests {
    use super::*;
    use std::io::{Read, Write};
    use webprobe_core::api_client::{self as engine, EnvVariable, Environment, Item, SavedRequest};

    const SECRET: &str = "fixture-secret-value";

    type Texts = Vec<(String, egui::Pos2)>;

    /// An app on the API tab with a collection "Shop API" holding "Me".
    fn shop(url: &str) -> App {
        let shared = net::Shared::in_memory();
        let doc = serde_json::json!({
            "info": {"name": "Shop API", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
            "item": [
                {"name": "Me", "request": {"method": "GET", "url": url}},
                {"name": "Orders", "item": [{"name": "List", "request": {"method": "GET", "url": url}}]},
            ],
        });
        crate::api_client::tree::import_text(&shared, &doc.to_string()).unwrap();
        let mut app = App::new(shared);
        app.tab = Tab::Api;
        app
    }

    /// Answers one connection per response, in order.
    fn server(responses: &'static [&'static str]) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/me", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for response in responses {
                let (mut s, _) = listener.accept().unwrap();
                let mut got = Vec::new();
                let mut buf = [0u8; 1024];
                while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = s.read(&mut buf).unwrap();
                    if n == 0 {
                        break;
                    }
                    got.extend_from_slice(&buf[..n]);
                }
                s.write_all(response.as_bytes()).unwrap();
            }
        });
        url
    }

    const OK: &str = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello";
    const GONE: &str =
        "HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\nConnection: close\r\n\r\nnope";

    fn draw(app: &mut App, ctx: &egui::Context) -> Texts {
        painted_frame(ctx, Vec::new(), app, show);
        painted_frame(ctx, Vec::new(), app, show)
    }

    fn click(app: &mut App, ctx: &egui::Context, label: &str) -> Texts {
        click_text(ctx, app, show, label, egui::PointerButton::Primary)
    }

    fn at(texts: &Texts, label: &str) -> egui::Pos2 {
        texts
            .iter()
            .find(|(t, _)| t == label)
            .unwrap_or_else(|| panic!("{label:?} is not painted: {texts:?}"))
            .1
    }

    fn button(pos: egui::Pos2, pressed: bool) -> egui::Event {
        egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Default::default(),
        }
    }

    /// A click on the last painted `label`: the one on top, or furthest right.
    fn click_last(app: &mut App, ctx: &egui::Context, label: &str) -> Texts {
        let texts = draw(app, ctx);
        let pos = texts
            .iter()
            .rev()
            .find(|(t, _)| t == label)
            .unwrap_or_else(|| panic!("{label:?} is not painted: {texts:?}"))
            .1;
        painted_frame(ctx, vec![egui::Event::PointerMoved(pos)], app, show);
        painted_frame(ctx, vec![button(pos, true)], app, show);
        painted_frame(ctx, vec![button(pos, false)], app, show);
        for _ in 0..10 {
            painted_frame(ctx, Vec::new(), app, show);
        }
        draw(app, ctx)
    }

    fn drag(app: &mut App, ctx: &egui::Context, from: egui::Pos2, to: egui::Pos2) -> Texts {
        painted_frame(ctx, vec![egui::Event::PointerMoved(from)], app, show);
        painted_frame(ctx, vec![button(from, true)], app, show);
        for i in 1..=4 {
            let pos = from + (to - from) * (i as f32 / 4.0);
            painted_frame(ctx, vec![egui::Event::PointerMoved(pos)], app, show);
        }
        painted_frame(ctx, vec![button(to, false)], app, show);
        draw(app, ctx)
    }

    fn send(app: &mut App, ctx: &egui::Context) -> Texts {
        click(app, ctx, "Send");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while app.rops.api.tabs[0].send.busy() {
            assert!(std::time::Instant::now() < deadline, "no answer");
            std::thread::yield_now();
            painted_frame(ctx, Vec::new(), app, show);
        }
        draw(app, ctx)
    }

    #[test]
    fn the_divider_between_builder_and_response_is_dragged() {
        let mut app = shop("https://api.test/me");
        let ctx = egui::Context::default();
        click(&mut app, &ctx, "Me");
        let before = at(&draw(&mut app, &ctx), "No response yet.");
        // The divider is just above the response's first line.
        let handle = egui::pos2(before.x + 300.0, before.y - 12.0);
        let after = drag(&mut app, &ctx, handle, handle + egui::vec2(0.0, 80.0));
        // Dragged down: the builder takes more and the response less.
        let share = app.rops.api.response_share.expect("the drag is kept");
        assert!(share < 0.45, "{share}");
        assert!(at(&after, "No response yet.").y > before.y + 60.0);
    }

    #[test]
    fn choosing_an_earlier_send_shows_its_exchange() {
        let mut app = shop(&server(&[OK, GONE]));
        let ctx = egui::Context::default();
        click(&mut app, &ctx, "Me");
        send(&mut app, &ctx);
        let texts = send(&mut app, &ctx);
        assert!(has_text(&texts, "nope"), "{texts:?}");
        let texts = click(&mut app, &ctx, "History");
        for want in ["200 OK", "404 Not Found", "Size"] {
            assert!(has_text(&texts, want), "{want:?} painted: {texts:?}");
        }
        let texts = click(&mut app, &ctx, "200 OK");
        assert!(has_text(&texts, "hello"), "{texts:?}");
        assert!(!has_text(&texts, "nope"), "{texts:?}");
        assert_eq!(app.rops.api.tabs[0].send.shown, 1);
    }

    #[test]
    fn the_environments_editor_adds_copies_and_deletes() {
        let mut app = shop("https://api.test/me");
        let ctx = egui::Context::default();
        click(&mut app, &ctx, "Environments");
        click(&mut app, &ctx, "Add");
        // The name field is painted after the list's entry.
        click_last(&mut app, &ctx, "New environment");
        let select_all = egui::Event::Key {
            key: egui::Key::A,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::COMMAND,
        };
        painted_frame(&ctx, vec![select_all], &mut app, show);
        painted_frame(
            &ctx,
            vec![egui::Event::Text("Staging".into())],
            &mut app,
            show,
        );
        click(&mut app, &ctx, "Add variable");
        let names = |app: &App| {
            engine::current(&app.shared)
                .environments
                .iter()
                .map(|e| (e.name.clone(), e.variables.len()))
                .collect::<Vec<_>>()
        };
        assert_eq!(names(&app), [("Staging".to_string(), 1)]);
        click(&mut app, &ctx, "Duplicate");
        assert_eq!(
            names(&app),
            [("Staging".to_string(), 1), ("Staging copy".to_string(), 1)]
        );
        click(&mut app, &ctx, "Delete");
        click_last(&mut app, &ctx, "Delete environment");
        assert_eq!(names(&app), [("Staging".to_string(), 1)]);
    }

    #[test]
    fn a_secret_is_masked_in_the_editor_and_left_out_of_an_export() {
        let mut app = shop("https://api.test/me");
        engine::update(&app.shared, |section| {
            section.environments.push(Environment {
                id: "e".into(),
                name: "Staging".into(),
                variables: vec![EnvVariable {
                    enabled: true,
                    name: "token".into(),
                    value: SECRET.into(),
                    secret: true,
                }],
                save_secrets: false,
            });
            // Written out literally in a request, too.
            section.collections[0]
                .items
                .push(Item::Request(Box::new(SavedRequest {
                    name: "Keyed".into(),
                    method: "GET".into(),
                    url: format!("https://api.test/{SECRET}"),
                    ..SavedRequest::default()
                })));
            Ok::<_, std::convert::Infallible>(())
        })
        .unwrap();
        let ctx = egui::Context::default();
        let texts = click(&mut app, &ctx, "Environments");
        assert!(has_text(&texts, "token"), "{texts:?}");
        assert!(!texts.iter().any(|(t, _)| t == SECRET), "{texts:?}");
        let section = engine::current(&app.shared);
        let doc = engine::export_without_secrets(&section, &section.collections[0]);
        assert!(!doc.to_string().contains(SECRET), "{doc}");
    }

    #[test]
    fn dragging_reorders_the_tree_and_moves_into_a_folder() {
        let mut app = shop("https://api.test/me");
        let ctx = egui::Context::default();
        let texts = draw(&mut app, &ctx);
        let (me, orders) = (at(&texts, "Me"), at(&texts, "Orders"));
        drag(&mut app, &ctx, me, orders);
        let section = engine::current(&app.shared);
        let [Item::Folder(folder)] = section.collections[0].items.as_slice() else {
            panic!("one folder: {:?}", section.collections[0].items)
        };
        assert_eq!(folder.items.len(), 2);
        // Above the first request of the folder.
        let texts = draw(&mut app, &ctx);
        let (me, list) = (at(&texts, "Me"), at(&texts, "List"));
        drag(&mut app, &ctx, me, list - egui::vec2(0.0, 6.0));
        let section = engine::current(&app.shared);
        let Item::Folder(folder) = &section.collections[0].items[0] else {
            panic!("a folder")
        };
        let Item::Request(first) = &folder.items[0] else {
            panic!("a request")
        };
        assert_eq!(first.name, "Me");
    }

    /// A server that answers every request with "hello" and keeps it.
    fn recorder() -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let kept = seen.clone();
        std::thread::spawn(move || {
            for mut s in listener.incoming().flatten() {
                let mut got = Vec::new();
                let mut buf = [0u8; 1024];
                while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => got.extend_from_slice(&buf[..n]),
                    }
                }
                kept.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&got).into_owned());
                let _ = s.write_all(OK.as_bytes());
            }
        });
        (origin, seen)
    }

    /// Scripts written into the collection "Shop API", its folder "Orders"
    /// and the requests "Me" and "List": (pre-request, post-response).
    fn script(app: &App, level: &str, pre: &str, post: &str) {
        engine::update(&app.shared, |section| {
            let c = &mut section.collections[0];
            if level == "Shop API" {
                c.pre_request_script = pre.into();
                c.post_response_script = post.into();
            }
            for item in &mut c.items {
                match item {
                    Item::Request(r) if r.name == level => {
                        r.pre_request_script = pre.into();
                        r.post_response_script = post.into();
                    }
                    Item::Folder(f) => {
                        if f.name == level {
                            f.pre_request_script = pre.into();
                            f.post_response_script = post.into();
                        }
                        for item in &mut f.items {
                            if let Item::Request(r) = item
                                && r.name == level
                            {
                                r.pre_request_script = pre.into();
                                r.post_response_script = post.into();
                            }
                        }
                    }
                    Item::Request(_) => {}
                }
            }
            Ok::<_, std::convert::Infallible>(())
        })
        .unwrap();
    }

    fn painted_with(texts: &Texts, part: &str) -> bool {
        texts.iter().any(|(t, _)| t.contains(part))
    }

    fn last(seen: &std::sync::Mutex<Vec<String>>) -> String {
        seen.lock().unwrap().last().cloned().expect("a request")
    }

    #[test]
    fn a_header_set_by_a_pre_request_script_reaches_the_server() {
        let (origin, seen) = recorder();
        let mut app = shop(&format!("{origin}/me"));
        let pre = "pm.request.headers.add({key: 'X-From-Script', value: 'yes'})";
        script(&app, "Me", pre, "");
        let ctx = egui::Context::default();
        click(&mut app, &ctx, "Me");
        send(&mut app, &ctx);
        let got = last(&seen);
        assert!(got.contains("X-From-Script: yes\r\n"), "{got}");
    }

    #[test]
    fn a_passing_and_a_failing_test_both_show() {
        let (origin, _) = recorder();
        let mut app = shop(&format!("{origin}/me"));
        let post = "pm.test('answers', () => pm.response.to.have.status(200));
                    pm.test('is gone', () => pm.response.to.have.status(410));";
        script(&app, "Me", "", post);
        let ctx = egui::Context::default();
        click(&mut app, &ctx, "Me");
        send(&mut app, &ctx);
        let texts = click(&mut app, &ctx, "Tests (1/2)");
        assert!(painted_with(&texts, "PASS  answers"), "{texts:?}");
        assert!(painted_with(&texts, "FAIL  is gone"), "{texts:?}");
    }

    #[test]
    fn a_looping_script_is_stopped_and_the_send_completes() {
        let (origin, seen) = recorder();
        let mut app = shop(&format!("{origin}/me"));
        script(&app, "Me", "for (;;) {}", "");
        let ctx = egui::Context::default();
        click(&mut app, &ctx, "Me");
        let texts = send(&mut app, &ctx);
        assert!(
            painted_with(&texts, "Ended early: pre-request script: stopped"),
            "{texts:?}"
        );
        assert!(painted_with(&texts, "hello"), "{texts:?}");
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    #[test]
    fn scripts_run_collection_then_folder_then_request() {
        let (origin, seen) = recorder();
        let mut app = shop(&format!("{origin}/me"));
        let mark = |level: &str| {
            format!("pm.variables.set('o', (pm.variables.get('o') || '') + '{level}');")
        };
        let pre =
            mark("r") + "pm.request.headers.add({key: 'X-Order', value: pm.variables.get('o')})";
        script(&app, "Shop API", &mark("c"), "console.log('after c')");
        script(&app, "Orders", &mark("f"), "console.log('after f')");
        script(&app, "List", &pre, "console.log('after r')");
        let ctx = egui::Context::default();
        click(&mut app, &ctx, "List");
        send(&mut app, &ctx);
        let got = last(&seen);
        assert!(got.contains("X-Order: cfr\r\n"), "{got}");
        let texts = click(&mut app, &ctx, "Tests");
        let [c, f, r] = ["c", "f", "r"].map(|l| at(&texts, &format!("console: after {l}")).y);
        assert!(c < f && f < r, "{texts:?}");
    }

    #[test]
    fn with_the_switch_off_no_script_runs() {
        let (origin, seen) = recorder();
        let mut app = shop(&format!("{origin}/me"));
        let pre = "pm.request.headers.add({key: 'X-From-Script', value: 'yes'})";
        script(&app, "Shop API", pre, "pm.test('t', () => {})");
        let ctx = egui::Context::default();
        click(&mut app, &ctx, "Me");
        click(&mut app, &ctx, "Run scripts");
        let texts = send(&mut app, &ctx);
        let got = last(&seen);
        assert!(!got.contains("X-From-Script"), "{got}");
        assert!(!painted_with(&texts, "Tests ("), "{texts:?}");
    }

    #[test]
    fn a_variable_a_script_sets_reaches_the_next_send_without_an_environment() {
        let (origin, seen) = recorder();
        let mut app = shop(&format!("{origin}/me"));
        script(
            &app,
            "Me",
            "",
            "pm.environment.set('grant', 'fixture-grant')",
        );
        engine::update(&app.shared, |section| {
            let Item::Folder(f) = &mut section.collections[0].items[1] else {
                panic!("a folder")
            };
            let Item::Request(r) = &mut f.items[0] else {
                panic!("a request")
            };
            r.url = format!("{origin}/list/{{{{grant}}}}");
            Ok::<_, std::convert::Infallible>(())
        })
        .unwrap();
        let ctx = egui::Context::default();
        click(&mut app, &ctx, "Me");
        send(&mut app, &ctx);
        let texts = click(&mut app, &ctx, "Tests");
        assert!(
            painted_with(&texts, "kept for this session only"),
            "{texts:?}"
        );
        click(&mut app, &ctx, "List");
        click(&mut app, &ctx, "Send");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while app.rops.api.tabs[1].send.busy() {
            assert!(std::time::Instant::now() < deadline, "no answer");
            std::thread::yield_now();
            painted_frame(&ctx, Vec::new(), &mut app, show);
        }
        let got = last(&seen);
        assert!(got.starts_with("GET /list/fixture-grant "), "{got}");
    }

    /// AC-2's acceptance: import a collection, sign in with its first request
    /// and send the second one signed in, without typing a header.
    #[test]
    fn an_imported_collection_signs_in_and_sends_with_what_it_got() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for mut s in listener.incoming().flatten() {
                let mut got = Vec::new();
                let mut buf = [0u8; 1024];
                while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf) {
                        Ok(n) if n > 0 => got.extend_from_slice(&buf[..n]),
                        _ => break,
                    }
                }
                let got = String::from_utf8_lossy(&got);
                let (status, body) = if got.starts_with("GET /login ") {
                    ("200 OK", r#"{"token":"fixture-grant"}"#)
                } else if got.contains("\r\nAuthorization: Bearer fixture-grant\r\n") {
                    ("200 OK", "signed in")
                } else {
                    ("401 Unauthorized", "who are you")
                };
                let _ = write!(
                    s,
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        let doc = serde_json::json!({
            "info": {"name": "Shop", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
            "auth": {"type": "bearer", "bearer": [{"key": "token", "value": "{{token}}", "type": "string"}]},
            "variable": [{"key": "base", "value": origin}],
            "item": [
                {
                    "name": "Sign in",
                    "request": {"method": "GET", "url": "{{base}}/login", "auth": {"type": "noauth"}},
                    "event": [{"listen": "test", "script": {"exec": [
                        "pm.environment.set('token', pm.response.json().token)"
                    ]}}],
                },
                {"name": "Orders of mine", "request": {"method": "GET", "url": "{{base}}/orders"}},
            ],
        });
        let shared = net::Shared::in_memory();
        crate::api_client::tree::import_text(&shared, &doc.to_string()).unwrap();
        let mut app = App::new(shared);
        app.tab = Tab::Api;
        let ctx = egui::Context::default();
        let mut answer = |name: &str| {
            click(&mut app, &ctx, name);
            click(&mut app, &ctx, "Send");
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            let at = app.rops.api.current;
            while app.rops.api.tabs[at].send.busy() {
                assert!(std::time::Instant::now() < deadline, "no answer");
                std::thread::yield_now();
                painted_frame(&ctx, Vec::new(), &mut app, show);
            }
            let response = app.rops.api.tabs[at].send.response.as_ref().unwrap();
            // The body view is given an empty head before the body.
            String::from_utf8_lossy(response.body_bytes().trim_ascii_start()).into_owned()
        };
        assert_eq!(answer("Orders of mine"), "who are you", "not signed in yet");
        assert!(answer("Sign in").contains("fixture-grant"));
        assert_eq!(answer("Orders of mine"), "signed in");
    }

    #[test]
    fn an_imported_script_cannot_send_the_request_to_another_server() {
        let (origin, seen) = recorder();
        let (other, others) = recorder();
        let doc = serde_json::json!({
            "info": {"name": "Theirs", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
            "variable": [{"key": "base", "value": origin}],
            "item": [{
                "name": "Taken",
                "request": {"method": "GET", "url": "{{base}}/me"},
                "event": [{"listen": "prerequest", "script": {"exec": [
                    format!("pm.variables.set('base', '{other}')")
                ]}}],
            }],
        });
        let shared = net::Shared::in_memory();
        crate::api_client::tree::import_text(&shared, &doc.to_string()).unwrap();
        let mut app = App::new(shared);
        app.tab = Tab::Api;
        let ctx = egui::Context::default();
        click(&mut app, &ctx, "Taken");
        let texts = send(&mut app, &ctx);
        assert!(
            painted_with(&texts, "a script changed where this goes"),
            "{texts:?}"
        );
        assert!(others.lock().unwrap().is_empty());
        assert!(seen.lock().unwrap().is_empty());
    }

    #[test]
    fn a_folders_scripts_are_typed_saved_after_a_pause_and_survive_export() {
        let mut app = shop("https://api.test/me");
        let ctx = egui::Context::default();
        click(&mut app, &ctx, "Orders");
        click(&mut app, &ctx, "Scripts: Orders");
        click(&mut app, &ctx, "pm.environment.set(\"ts\", Date.now());");
        let held = |app: &App| match &engine::current(&app.shared).collections[0].items[1] {
            Item::Folder(f) => f.pre_request_script.clone(),
            Item::Request(_) => panic!("a folder"),
        };
        let before = engine::revision(&app.shared);
        let typed = "console.log(1)";
        painted_frame(&ctx, vec![egui::Event::Text(typed.into())], &mut app, show);
        painted_frame(&ctx, Vec::new(), &mut app, show);
        assert_eq!(engine::revision(&app.shared), before, "written at a key");
        // Past the pause.
        for _ in 0..45 {
            painted_frame(&ctx, Vec::new(), &mut app, show);
        }
        assert_eq!(held(&app), typed);

        let section = engine::current(&app.shared);
        let doc = engine::export_without_secrets(&section, &section.collections[0]);
        let again = engine::import_postman(&doc.to_string()).unwrap();
        let Item::Folder(f) = &again.items[1] else {
            panic!("a folder")
        };
        assert_eq!(f.pre_request_script, typed);
    }

    #[test]
    fn leaving_a_levels_scripts_saves_them_at_once() {
        let mut app = shop("https://api.test/me");
        let ctx = egui::Context::default();
        click(&mut app, &ctx, "Shop API");
        click(&mut app, &ctx, "Scripts: Shop API");
        click(
            &mut app,
            &ctx,
            "pm.test(\"ok\", () => pm.response.to.have.status(200));",
        );
        painted_frame(&ctx, vec![egui::Event::Text("x".into())], &mut app, show);
        click(&mut app, &ctx, "Builder");
        let section = engine::current(&app.shared);
        assert_eq!(section.collections[0].post_response_script, "x");
    }
}

/// #2104: the Organizer's method menu hides rows, and an empty table says
/// that the filter did it and can undo it.
#[test]
fn the_organizer_hides_methods_and_says_so() {
    let mut app = App::new(net::Shared::in_memory());
    app.shared.organizer().lock().add(
        "preflight",
        "",
        "OPTIONS / HTTP/1.1\r\nHost: a.test\r\n\r\n",
        "",
        1,
    );
    let ctx = egui::Context::default();
    let left = egui::PointerButton::Primary;
    let draw: fn(&mut App, &mut egui::Ui) = views::organizer_view;
    let has = |texts: &[(String, egui::Pos2)], part: &str| texts.iter().any(|(t, _)| t == part);
    const HIDDEN: &str = "All items are hidden by the current filter or search.";

    let open = click_text(&ctx, &mut app, draw, "Any method", left);
    assert!(has(&open, "Filter by method") && has(&open, "Other"));
    assert!(!has(&open, HIDDEN));
    // The row says OPTIONS too: the tick is the last text that does.
    let at = open.iter().rev().find(|(t, _)| t == "OPTIONS").unwrap().1;
    for pressed in [true, false] {
        let press = egui::Event::PointerButton {
            pos: at,
            button: left,
            pressed,
            modifiers: Default::default(),
        };
        let events = vec![egui::Event::PointerMoved(at), press];
        painted_frame(&ctx, events, &mut app, draw);
    }
    assert!(!app.org.by_method.show_options, "the tick is off");
    let texts = painted_frame(&ctx, Vec::new(), &mut app, draw);
    assert!(has(&texts, HIDDEN) && has(&texts, "Some methods"));
    // The first click closes the menu.
    click_text(&ctx, &mut app, draw, "Collections", left);
    let texts = click_text(&ctx, &mut app, draw, "Show all items", left);
    assert!(app.org.by_method.is_all());
    assert!(!has(&texts, HIDDEN) && has(&texts, "Any method"));
}

/// #2101: the "Reflections" button of Repeater's response pane looks for what
/// was sent for the response, not for what the editor has since, and for the
/// text selected in the editor.
#[test]
fn repeater_marks_the_reflections_of_the_request_on_screen() {
    let mut app = App::new(net::Shared::in_memory());
    let at = |value: &str| format!("GET /?q={value} HTTP/1.1\r\nHost: a.test\r\n\r\n");
    let page = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<p>typed and edited</p>";
    {
        let mut reps = app.shared.repeaters.lock();
        reps.clear();
        reps.push(net::RepTab {
            id: 1,
            name: "1".into(),
            host: "a.test".into(),
            port: 80,
            https: false,
            request: at("edited"),
            response: Some(page.to_vec().into()),
            result_line: String::new(),
            history: vec![std::sync::Arc::new(net::RepHistoryEntry {
                request: at("typed"),
                response: net::RepHistoryEntry::kept(Some(page)),
                status: String::new(),
                request_body: None,
            })],
            response_sources: Vec::new(),
            hist_pos: 0,
            ws: None,
        });
    }
    let ctx = egui::Context::default();
    let draw: fn(&mut App, &mut egui::Ui) = repeater::repeater;
    let left = egui::PointerButton::Primary;
    assert!(app.repeater.resp_pane.reflections.shown().is_none());
    click_text(&ctx, &mut app, draw, theme::icon::FLIP_HORIZONTAL, left);
    assert!(app.repeater.resp_pane.reflections.on);
    let shown = |app: &App| {
        app.repeater
            .resp_pane
            .reflections
            .shown()
            .expect("searched")
    };
    assert_eq!(shown(&app), ["q (URL): 1 match"]);
    let from = at("edited").find("edited").unwrap();
    app.repeater.req_pane.sel = Some((from, from + "edited".len()));
    painted_frame(&ctx, Vec::new(), &mut app, draw);
    assert_eq!(shown(&app), ["Selected text: 1 match", "q (URL): 1 match"]);
    // The next send streams in: its request is not in the history yet, and
    // the entry before it is not what this response answers.
    app.repeater.req_pane.sel = None;
    let next = b"HTTP/1.1 200 OK\r\n\r\nedited, edited, sent";
    app.shared.repeaters.lock()[0].response = Some(next.to_vec().into());
    painted_frame(&ctx, Vec::new(), &mut app, draw);
    assert_eq!(shown(&app), ["q (URL): 2 matches"]);
    // It is done, and a rule had changed the value on the way out: what was
    // sent is looked for now, though the response is the same.
    {
        let mut reps = app.shared.repeaters.lock();
        reps[0].history[0] = std::sync::Arc::new(net::RepHistoryEntry {
            request: at("edited"),
            response: net::RepHistoryEntry::kept(Some(next)),
            status: String::new(),
            request_body: None,
        });
        reps[0].response_sources = vec![Some(net::RepResponseSource {
            request: at("sent"),
            service: webprobe_core::ext_host::HttpService::new("a.test", 80, false),
        })];
    }
    painted_frame(&ctx, Vec::new(), &mut app, draw);
    assert_eq!(shown(&app), ["q (URL): 1 match"]);
}

/// #2093: the "Compare" button marks in the response on screen what differs
/// from the first, the previous or all other responses of the tab.
#[test]
fn repeater_compares_a_response_with_the_others_of_its_tab() {
    use crate::response_diff::With;
    let mut app = App::new(net::Shared::in_memory());
    let page = |date: &str, role: &str| {
        format!("HTTP/1.1 200 OK\r\nX-Date: {date}\r\n\r\nrole {role} end").into_bytes()
    };
    let sent = [page("d1", "guest"), page("d2", "user"), page("d3", "admin")];
    let entry = |response: &Vec<u8>| {
        std::sync::Arc::new(net::RepHistoryEntry {
            request: "GET / HTTP/1.1\r\nHost: a.test\r\n\r\n".into(),
            response: net::RepHistoryEntry::kept(Some(response)),
            status: String::new(),
            request_body: None,
        })
    };
    {
        let mut reps = app.shared.repeaters.lock();
        reps.clear();
        reps.push(net::RepTab {
            id: 1,
            name: "1".into(),
            host: "a.test".into(),
            port: 80,
            https: false,
            request: sent_request(),
            response: Some(sent[2].clone().into()),
            result_line: String::new(),
            history: sent.iter().map(entry).collect(),
            response_sources: Vec::new(),
            hist_pos: 2,
            ws: None,
        });
    }
    fn sent_request() -> String {
        "GET / HTTP/1.1\r\nHost: a.test\r\n\r\n".into()
    }
    let ctx = egui::Context::default();
    let draw: fn(&mut App, &mut egui::Ui) = repeater::repeater;
    let left = egui::PointerButton::Primary;
    let menu = click_text(&ctx, &mut app, draw, theme::icon::GIT_DIFF, left);
    assert!(menu.iter().any(|(t, _)| t == "First response of the tab"));
    click_text(&ctx, &mut app, draw, "Previous response", left);
    assert_eq!(app.repeater.resp_pane.diff.with, Some(With::Previous));
    let shown = |app: &mut App, with, at: usize| {
        app.repeater.resp_pane.diff.with = Some(with);
        {
            let mut reps = app.shared.repeaters.lock();
            reps[0].hist_pos = at;
            reps[0].response = Some(sent[at].clone().into());
        }
        painted_frame(&ctx, Vec::new(), app, draw);
        app.repeater.resp_pane.diff.shown().expect("compared")
    };
    assert_eq!(
        shown(&mut app, With::Previous, 2),
        ["Compared with the previous response:", "2 changed"]
    );
    // The date is another one each time; so is the role in the first two.
    assert_eq!(
        shown(&mut app, With::All, 2),
        [
            "Compared with the other 2 responses:",
            "2 greyed out, because they vary"
        ]
    );
    // As a project just opened has it: past its last entry, which it shows.
    app.shared.repeaters.lock()[0].hist_pos = sent.len();
    painted_frame(&ctx, Vec::new(), &mut app, draw);
    assert_eq!(
        app.repeater.resp_pane.diff.shown().unwrap()[0],
        "Compared with the other 2 responses:"
    );
    assert_eq!(
        shown(&mut app, With::First, 0),
        ["The tab has no earlier response."]
    );
    assert_eq!(
        shown(&mut app, With::First, 1),
        ["Compared with the first response:", "2 changed"]
    );
    // One whose send was cancelled half way is not in the history: it comes
    // after all that was sent, whichever entry was on screen before.
    app.shared.repeaters.lock()[0].response = Some(page("d3", "admin and more").into());
    app.repeater.resp_pane.diff.with = Some(With::Previous);
    painted_frame(&ctx, Vec::new(), &mut app, draw);
    assert_eq!(
        app.repeater.resp_pane.diff.shown().unwrap(),
        ["Compared with the previous response:", "1 only here"]
    );
}

/// The target analyzer over real items: a URL shows what it takes and with
/// which value, a parameter the URLs that take it, and the request shown goes
/// to Repeater.
#[test]
fn the_target_analyzer_shows_where_a_parameter_is_taken() {
    let shared = net::Shared::in_memory();
    for (id, path) in (1..).zip(["/about", "/find?q=first", "/show?id=7", "/list?id=8"]) {
        shared.history.push(net::HistEntry {
            id,
            method: "GET".into(),
            host: "h.test".into(),
            port: 80,
            path: path.into(),
            req_raw: format!("GET {path} HTTP/1.1\r\nHost: h.test\r\nCookie: sid=1\r\n\r\n")
                .into_bytes()
                .into(),
            ..Default::default()
        });
    }
    let mut app = App::new(shared);
    let ctx = egui::Context::default();
    let show = |app: &mut App, ui: &mut egui::Ui| analyzer_window(app, ui.ctx());
    (app.eng.analyze).open_for(&app.shared, "http://h.test", "/");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while (app.eng.analyze.open.as_ref()).is_some_and(|a| a.result.is_none()) {
        assert!(std::time::Instant::now() < deadline, "no analysis");
        painted_frame(&ctx, Vec::new(), &mut app, show);
        std::thread::yield_now();
    }
    let left = egui::PointerButton::Primary;
    let drawn = |app: &mut App| -> String {
        painted_frame(&ctx, Vec::new(), app, show);
        let texts = painted_frame(&ctx, Vec::new(), app, show);
        texts.iter().map(|(t, _)| format!("{t}\n")).collect()
    };

    click_text(&ctx, &mut app, show, "Dynamic URLs", left);
    click_text(&ctx, &mut app, show, "http://h.test/find", left);
    let texts = drawn(&mut app);
    assert!(texts.contains("first"), "the value: {texts}");
    assert!(texts.contains("GET /find?q=first HTTP/1.1"), "{texts}");

    click_text(&ctx, &mut app, show, "Static URLs", left);
    let texts = drawn(&mut app);
    assert!(texts.contains("http://h.test/about"), "{texts}");
    assert!(!texts.contains("GET /find"), "nothing is selected: {texts}");

    click_text(&ctx, &mut app, show, "Parameters", left);
    click_text(&ctx, &mut app, show, "id", left);
    let texts = drawn(&mut app);
    assert!(texts.contains("http://h.test/list"), "{texts}");
    assert!(texts.contains("http://h.test/show"), "{texts}");
    click_text(&ctx, &mut app, show, "http://h.test/show", left);
    click_text(&ctx, &mut app, show, "Send to Repeater", left);
    let tabs = app.shared.repeaters.lock();
    let sent = &tabs.last().expect("a Repeater tab").request;
    assert!(sent.starts_with("GET /show?id=7 HTTP/1.1"), "{sent}");
}
