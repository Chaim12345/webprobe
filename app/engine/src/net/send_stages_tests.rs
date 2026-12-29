//! The steps of a send, over HTTP and over TLS: the two have to do the same
//! (docs/SEND-PATH-PLAN.md).

use super::*;
use std::io::{Read, Write};
use webprobe_support::ext::{Annotations, HttpService, ProxyAction, ProxyHooks};
use webprobe_support::streaming::{BodyMode, ResponseSink};

const FIXTURE_PASSWORD: &str = "fixture-only";

/// Keeps the requests it is shown and marks those it lets through; answers
/// `/spoof` itself.
#[derive(Default)]
struct Marker(Mutex<Vec<String>>);

impl ProxyHooks for Marker {
    fn extension_name(&self) -> &str {
        "Send stage marker"
    }
    fn handle_http_request(
        &self,
        _tool: &str,
        _svc: &HttpService,
        req: &mut Vec<u8>,
        ann: &mut Annotations,
    ) -> ProxyAction {
        self.0.lock().push(text(req));
        if req.starts_with(b"GET /spoof ") {
            ann.spoofed_response = Some(b"HTTP/1.1 299 Spoofed\r\n\r\n".to_vec());
            return ProxyAction::Drop;
        }
        let at = req.windows(2).position(|w| w == b"\r\n").unwrap() + 2;
        req.splice(at..at, b"X-Ext: 1\r\n".iter().copied());
        ProxyAction::Continue
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// One origin and what sends to it.
struct Lab {
    shared: Arc<Shared>,
    marker: Arc<Marker>,
    https: bool,
    port: u16,
    /// The request heads the origin got, one for each connection.
    got: Arc<Mutex<Vec<String>>>,
}

impl Lab {
    fn send(&self, ctx: &SendContext, path: &str, sink: Option<&mut dyn ResponseSink>) -> Upstream {
        let request = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        let send = if self.https {
            send_tls_raw_with
        } else {
            send_raw_with
        };
        let request = request.as_bytes();
        send(&self.shared, ctx, "127.0.0.1", self.port, request, sink)
    }
}

/// Reads one request and answers it: 401 for `/private` without credentials.
fn serve(mut client: impl Read + Write, got: &Mutex<Vec<String>>) {
    let (mut head, mut byte) = (Vec::new(), [0u8; 1]);
    while !head.ends_with(b"\r\n\r\n") && client.read(&mut byte).is_ok_and(|n| n == 1) {
        head.push(byte[0]);
    }
    let head = text(&head);
    let refused = head.starts_with("GET /private ") && !head.contains("\r\nAuthorization: ");
    got.lock().push(head);
    let status = if refused {
        "401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"x\""
    } else {
        "200 OK"
    };
    let answer = format!("HTTP/1.1 {status}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
    let _ = client.write_all(answer.as_bytes());
    let _ = client.flush();
}

/// Runs `check` against an origin over HTTP and against one over TLS.
fn both(check: impl Fn(&Lab)) {
    for https in [false, true] {
        let shared = Shared::in_memory();
        let marker = Arc::new(Marker::default());
        let hooks: Arc<dyn ProxyHooks> = marker.clone();
        crate::ext_host::with_host(&shared, |host| {
            host.extensions.push(crate::ext_host::LoadedExtension {
                enabled: true,
                hooks,
                source: None,
                launch: Default::default(),
            });
        });
        let config = (shared.mitm)
            .server_config_with_alpn("localhost", vec![b"http/1.1".to_vec()])
            .unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let got = Arc::new(Mutex::new(Vec::new()));
        let log = got.clone();
        std::thread::spawn(move || {
            for tcp in listener.incoming().flatten() {
                let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
                if https {
                    let conn = rustls::ServerConnection::new(config.clone()).unwrap();
                    let mut tls = rustls::StreamOwned::new(conn, tcp);
                    serve(&mut tls, &log);
                    tls.conn.send_close_notify();
                    let _ = tls.flush();
                } else {
                    serve(tcp, &log);
                }
            }
        });
        check(&Lab {
            shared,
            marker,
            https,
            port,
            got,
        });
    }
}

fn scanner() -> SendContext {
    let _tool = tool_scope("Scanner");
    SendContext::capture()
}

/// Cookies, then session rules, then extensions; what an extension made of
/// the request is what goes out and what is logged.
#[test]
fn a_send_runs_its_steps_in_order() {
    both(|lab| {
        (lab.shared.session.cookie_jar.lock()).set_cookie(
            "127.0.0.1",
            "/",
            "a=1; Path=/",
            util::now_secs(),
        );
        lab.shared.session.rules.lock().push(SessionRule {
            action: "set header".into(),
            value: "X-Rule: 1".into(),
            tools: vec!["Scanner".into()],
            ..SessionRule::new()
        });
        let up = lab.send(&scanner(), "/a", None);
        assert!(up.resp.is_some(), "https {}: {:?}", lab.https, up.error);

        let shown = lab.marker.0.lock().clone();
        assert_eq!(shown.len(), 1);
        assert!(shown[0].contains("\r\nCookie: a=1\r\n"), "{}", shown[0]);
        assert!(shown[0].contains("\r\nX-Rule: 1\r\n"), "{}", shown[0]);
        assert!(!shown[0].contains("X-Ext"));
        let got = lab.got.lock().clone();
        assert_eq!(got.len(), 1);
        for header in ["Cookie: a=1", "X-Rule: 1", "X-Ext: 1"] {
            assert!(got[0].contains(&format!("\r\n{header}\r\n")), "{}", got[0]);
        }
        let handled = up.handled.expect("the handlers saw it").request;
        assert_eq!(
            text(&handled),
            shown[0].replacen("\r\n", "\r\nX-Ext: 1\r\n", 1)
        );
        let rows = tool_rows(&lab.shared);
        assert_eq!(rows.len(), 1);
        assert_eq!(
            (rows[0].tool.as_str(), rows[0].https),
            ("Scanner", lab.https)
        );
        assert_eq!(rows[0].request.as_deref(), Some(handled.as_slice()));
    });
}

#[test]
fn a_spoofed_answer_is_logged_and_not_sent() {
    both(|lab| {
        let up = lab.send(&scanner(), "/spoof", None);
        assert!(text(&up.resp.unwrap()).starts_with("HTTP/1.1 299"));
        assert!(up.handled.is_some());
        assert_eq!(tool_rows(&lab.shared).len(), 1);
        assert!(lab.got.lock().is_empty(), "https {}: sent", lab.https);
    });
}

/// Nothing runs for a request that must not be sent.
#[test]
fn an_out_of_scope_send_runs_no_step() {
    both(|lab| {
        set_out_of_scope_requests(
            &lab.shared,
            OutOfScopeRequests {
                drop_all: true,
                ..Default::default()
            },
        );
        let up = lab.send(&scanner(), "/a", None);
        assert!(up.error.unwrap().contains("out-of-scope"));
        assert!(lab.marker.0.lock().is_empty());
        assert!(tool_rows(&lab.shared).is_empty());
        assert!(lab.got.lock().is_empty());
    });
}

/// A macro sends while the tool's own request waits: it is not the tool's.
#[test]
fn a_session_macros_send_skips_the_handlers() {
    both(|lab| {
        let up = lab.send(&scanner().for_session(), "/login", None);
        assert!(up.resp.is_some(), "https {}: {:?}", lab.https, up.error);
        assert!(up.handled.is_none());
        assert!(lab.marker.0.lock().is_empty());
        assert_eq!(lab.got.lock().len(), 1);
    });
}

/// Takes every response as a stream when `stream` is set.
struct Taking {
    stream: bool,
    taken: bool,
}

impl ResponseSink for Taking {
    fn head(&mut self, _: &[u8]) -> BodyMode {
        self.taken = self.stream;
        if self.stream {
            BodyMode::Stream
        } else {
            BodyMode::Buffer
        }
    }
    fn wire(&mut self, _: &[u8]) -> std::io::Result<()> {
        Ok(())
    }
    fn payload(&mut self, _: &[u8]) {}
    fn end(&mut self, _: bool) {}
    fn streamed(&self) -> bool {
        self.taken
    }
    fn take_whole(&mut self) -> Option<Vec<u8>> {
        self.taken.then(|| WHOLE.to_vec())
    }
}

const WHOLE: &[u8] = b"HTTP/1.1 200 OK\r\n\r\nthe whole stream";

/// Repeater reads its responses as they arrive. Its sends take the steps of
/// every other tool all the same, and what follows gets the whole response.
#[test]
fn repeater_takes_the_same_steps_with_a_sink_of_its_own() {
    both(|lab| {
        lab.shared.session.rules.lock().push(SessionRule {
            action: "set header".into(),
            value: "X-Rule: 1".into(),
            tools: vec!["Repeater".into()],
            ..SessionRule::new()
        });
        let ctx = {
            let _tool = tool_scope("Repeater");
            SendContext::capture()
        };
        let mut sink = Taking {
            stream: true,
            taken: false,
        };
        let up = lab.send(&ctx, "/a", Some(&mut sink));
        assert_eq!(up.resp.as_deref(), Some(WHOLE), "https {}", lab.https);
        let shown = lab.marker.0.lock().clone();
        assert_eq!(shown.len(), 1);
        assert!(shown[0].contains("\r\nX-Rule: 1\r\n"), "{}", shown[0]);
        assert!(lab.got.lock()[0].contains("\r\nX-Ext: 1\r\n"));
        let rows = tool_rows(&lab.shared);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].response.as_deref(), Some(WHOLE));
    });
}

/// Credentials of the settings go out and are logged, but a request made
/// from this one can leave them out.
#[test]
fn credentials_of_the_settings_are_told_apart() {
    both(|lab| {
        platform_auth::set(&lab.shared, fixture_credentials());
        // The first send is challenged, the second has them from the start.
        for _ in 0..2 {
            let up = lab.send(&scanner(), "/private", None);
            let handled = up.handled.expect("the handlers saw it");
            let sent = text(&handled.request);
            assert!(sent.contains("\r\nAuthorization: Basic "), "{sent}");
            let without = text(&handled.without_credentials.expect("some were added"));
            assert!(!without.contains("Authorization"), "{without}");
            assert!(without.contains("X-Ext: 1"), "{without}");
        }
        assert_eq!(lab.got.lock().len(), 3);
    });
}

fn fixture_credentials() -> platform_auth::PlatformAuth {
    platform_auth::PlatformAuth {
        do_platform_authentication: true,
        prompt_on_authentication_failure: false,
        credentials: vec![platform_auth::Credential {
            destination_host: "127.0.0.1".into(),
            auth_type: "basic".into(),
            username: "fixture".into(),
            password: FIXTURE_PASSWORD.into(),
            ..Default::default()
        }],
    }
}

/// A 401 is answered with the credentials, but not once the caller has had
/// the response.
#[test]
fn a_streamed_401_is_not_sent_again() {
    both(|lab| {
        for (stream, sends) in [(true, 1), (false, 2)] {
            platform_auth::set(&lab.shared, fixture_credentials());
            lab.got.lock().clear();
            let mut sink = Taking {
                stream,
                taken: false,
            };
            lab.send(&scanner(), "/private", Some(&mut sink));
            let sent = lab.got.lock().len();
            assert_eq!(sent, sends, "https {}, streamed {stream}", lab.https);
        }
    });
}

/// HTTP/3 has no plain form: such a send fails and is not made another way.
#[test]
fn plain_http_refuses_forced_http3() {
    both(|lab| {
        if lab.https {
            return;
        }
        let ctx = scanner().with_http2(Some(Http2Choice {
            want_h2: None,
            strip_connection: true,
            force_h2: false,
            force_h3: true,
            reuse: ConnReuse::default(),
        }));
        let up = lab.send(&ctx, "/a", None);
        assert_eq!(
            up.error.as_deref(),
            Some("HTTP/3 needs HTTPS: the target is plain HTTP")
        );
        assert!(lab.got.lock().is_empty());
    });
}
