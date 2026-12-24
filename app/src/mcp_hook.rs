//! UI automation through egui-mcp-server (feature `mcp`, opt-in: build with
//! `--features mcp`).
//!
//! A build with `mcp` runs egui-mcp-client's IPC server so an agent can take
//! screenshots, click, type and read the widget tree (the tree comes from
//! AccessKit). Without the feature (the default) every method is a no-op and
//! neither egui-mcp-client nor its tokio runtime is compiled.

use eframe::egui;

#[cfg(feature = "mcp")]
struct Live {
    client: egui_mcp_client::McpClient,
    rt: std::sync::Arc<tokio::runtime::Runtime>,
    /// Clicks are delivered over several frames (move, press, release) like
    /// a real pointer: a widget must be hovered before it can be pressed, and
    /// table rows ignore a move+press+release that arrives in one frame.
    staged: std::cell::RefCell<std::collections::VecDeque<Vec<egui::Event>>>,
    waker_set: std::cell::Cell<bool>,
    /// When this frame's UI started (get_frame_stats reports build time).
    frame_start: std::cell::Cell<Option<std::time::Instant>>,
    /// The socket this app binds, removed again when the app exits (#569).
    socket: std::path::PathBuf,
    /// Identity (device, inode) of the socket file this app bound, learned
    /// synchronously at bind time. `None` when the bind failed, e.g. another
    /// running app owns the socket: that file is not ours to remove.
    bound: Option<SocketId>,
}

/// Device and inode of a file: the identity of the socket this app bound.
#[cfg(feature = "mcp")]
type SocketId = (u64, u64);

#[cfg(feature = "mcp")]
fn socket_id(path: &std::path::Path) -> Option<SocketId> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(path).ok()?;
    Some((meta.dev(), meta.ino()))
}

#[cfg(feature = "mcp")]
impl Drop for Live {
    fn drop(&mut self) {
        // Unlink only the file this app bound: a socket another instance
        // owns, or one a third party rebound at the path, has another inode.
        if self.bound.is_some() && socket_id(&self.socket) == self.bound {
            remove_socket(&self.socket, &egui_mcp_client::fallback_socket_path());
        }
    }
}

/// Remove the socket file this app bound, and its private parent directory
/// when that is the empty per-user fallback dir. Leaves any other file,
/// a non-empty directory, and a shared `XDG_RUNTIME_DIR` alone.
#[cfg(feature = "mcp")]
fn remove_socket(path: &std::path::Path, fallback: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        let is_socket = std::fs::symlink_metadata(path)
            .map(|m| m.file_type().is_socket())
            .unwrap_or(false);
        if is_socket {
            let _ = webprobe_core::files::remove(path);
        }
        if path == fallback
            && let Some(dir) = path.parent()
        {
            // Fails, and keeps the dir, unless it is empty.
            let _ = std::fs::remove_dir(dir);
        }
    }
    #[cfg(not(unix))]
    let _ = (path, fallback);
}

#[cfg(feature = "mcp")]
pub struct Mcp {
    /// `None` during `cargo test` and before [`Mcp::start`]. The UI thread
    /// never builds a Tokio runtime or binds the shared socket in that state.
    live: Option<Live>,
}

#[cfg(not(feature = "mcp"))]
pub struct Mcp;

#[cfg(feature = "mcp")]
impl Mcp {
    /// Listener used by a normal build. Unit tests call [`Self::for_app`],
    /// which returns an inactive hook instead.
    #[cfg(not(test))]
    fn start() -> Self {
        let rt = std::sync::Arc::new(
            tokio::runtime::Runtime::new().expect("tokio runtime for egui-mcp"),
        );
        Self::serve_at(egui_mcp_client::McpClient::new(), rt)
    }

    /// Bind the client's socket now, then serve it in the background. The
    /// bind result is known before this returns, so the hook never holds a
    /// socket it did not bind, however soon the app exits (#585).
    fn serve_at(
        client: egui_mcp_client::McpClient,
        rt: std::sync::Arc<tokio::runtime::Runtime>,
    ) -> Self {
        let path = rt.block_on(client.socket_path());
        let bound = match rt.block_on(egui_mcp_client::bind_listener(&path)) {
            Ok(listener) => {
                let id = socket_id(&path);
                let server = client.clone();
                rt.spawn(async move {
                    let _ = egui_mcp_client::IpcServer::serve(server, listener).await;
                });
                id
            }
            Err(_) => {
                tracing::warn!(target: "webprobe", event_code = "ui.mcp.unavailable", "UI automation endpoint unavailable");
                None
            }
        };
        Self::from_live(client, rt, bound)
    }

    /// `App::new` entry. `cargo test` compiles this crate with `cfg(test)`,
    /// so the shared socket and the Tokio runtime stay down while every
    /// other `App::new` caller still starts the listener.
    pub fn for_app() -> Self {
        #[cfg(test)]
        {
            Self::inactive()
        }
        #[cfg(not(test))]
        {
            Self::start()
        }
    }

    /// No runtime and no socket. Frame methods are no-ops.
    #[cfg(test)]
    pub fn inactive() -> Self {
        Mcp { live: None }
    }

    /// The listener task is running. False in unit tests and when `mcp` is off.
    #[cfg(test)]
    pub fn is_running(&self) -> bool {
        self.live.is_some()
    }

    fn from_live(
        client: egui_mcp_client::McpClient,
        rt: std::sync::Arc<tokio::runtime::Runtime>,
        bound: Option<SocketId>,
    ) -> Self {
        let socket = rt.block_on(client.socket_path());
        Mcp {
            live: Some(Live {
                client,
                rt,
                socket,
                bound,
                staged: Default::default(),
                waker_set: Default::default(),
                frame_start: Default::default(),
            }),
        }
    }

    /// Client with no IPC server, so tests can queue commands without binding
    /// the shared socket.
    #[cfg(test)]
    fn idle_for_test() -> Self {
        let rt = std::sync::Arc::new(
            tokio::runtime::Runtime::new().expect("tokio runtime for egui-mcp tests"),
        );
        let client = egui_mcp_client::McpClient::with_socket_path(std::path::PathBuf::from(
            "/tmp/webprobe-mcp-idle-not-bound.sock",
        ));
        Self::from_live(client, rt, None)
    }

    /// The hook a normal build starts, on `socket`: binds first, then serves.
    #[cfg(test)]
    fn serving_for_test(socket: &std::path::Path) -> Self {
        let rt = std::sync::Arc::new(
            tokio::runtime::Runtime::new().expect("tokio runtime for egui-mcp tests"),
        );
        Self::serve_at(
            egui_mcp_client::McpClient::with_socket_path(socket.to_path_buf()),
            rt,
        )
    }

    #[cfg(test)]
    fn queue_for_test(&self, input: egui_mcp_client::PendingInput) {
        let live = self.live.as_ref().expect("idle mcp hook");
        assert!(
            live.client.try_queue_input(input),
            "queueing an input must not park on the tokio runtime"
        );
    }

    /// Inputs sent by the agent, merged into the frames' input in the order
    /// they were sent, one step per frame (see `steps`).
    pub fn inject(&self, ctx: &egui::Context, raw: &mut egui::RawInput) {
        let Some(live) = self.live.as_ref() else {
            return;
        };
        let mut staged = live.staged.borrow_mut();
        match live.client.try_take_pending_inputs() {
            Some(inputs) => {
                for input in inputs {
                    staged.extend(steps(input));
                }
            }
            None => ctx.request_repaint(),
        }
        if let Some(events) = staged.pop_front() {
            raw.events.extend(events);
            ctx.request_repaint();
        }
        if !staged.is_empty() {
            ctx.request_repaint();
        }
    }

    /// Mark the start of the frame's UI pass.
    pub fn begin_frame(&self) {
        if let Some(live) = self.live.as_ref() {
            live.frame_start.set(Some(std::time::Instant::now()));
        }
    }

    /// Per frame: answer screenshot requests, draw requested highlights.
    /// Shared state is polled with `try_lock`; the UI thread does not call
    /// `Runtime::block_on`.
    pub fn frame(&self, ctx: &egui::Context) {
        let Some(live) = self.live.as_ref() else {
            return;
        };
        if let Some(t0) = live.frame_start.take() {
            live.client.try_record_frame(t0.elapsed());
        }
        // Event-driven: the IPC server wakes the UI when a request arrives
        // (polling with a 100 ms repaint kept a software-rendered window at
        // ~110% CPU while idle).
        if !live.waker_set.get() {
            let c = ctx.clone();
            live.client
                .set_waker(std::sync::Arc::new(move || c.request_repaint()));
            live.waker_set.set(true);
        }
        match live.client.try_take_screenshot_request() {
            Some(true) => {
                let client = live.client.clone();
                let rt = live.rt.clone();
                ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(
                    egui::ScreenshotCallback::new(move |img| {
                        let rgba: Vec<u8> =
                            img.pixels().iter().flat_map(|p| p.to_array()).collect();
                        let png = compressed_png(img.width() as u32, img.height() as u32, &rgba);
                        let c = client.clone();
                        rt.spawn(async move { c.set_screenshot(png).await });
                    }),
                ));
                ctx.request_repaint();
            }
            Some(false) => {}
            None => ctx.request_repaint(),
        }
        match live.client.try_get_highlights() {
            Some(highlights) => egui_mcp_client::draw_highlights(ctx, &highlights),
            None => ctx.request_repaint(),
        }
    }
}

/// The frames one agent input becomes. Pointer actions are spread over
/// frames like a real pointer (hover, press, release), because a widget must
/// be hovered before it can be pressed and table rows ignore a click that
/// arrives in one frame. Everything shares one queue, so a key sent after a
/// click lands in the field the click focused.
#[cfg(feature = "mcp")]
fn steps(input: egui_mcp_client::PendingInput) -> Vec<Vec<egui::Event>> {
    use egui_mcp_client::PendingInput as P;
    let button = |b: &egui_mcp_client::MouseButton| match b {
        egui_mcp_client::MouseButton::Right => egui::PointerButton::Secondary,
        egui_mcp_client::MouseButton::Middle => egui::PointerButton::Middle,
        _ => egui::PointerButton::Primary,
    };
    let press = |pos, button, pressed| egui::Event::PointerButton {
        pos,
        button,
        pressed,
        modifiers: egui::Modifiers::NONE,
    };
    match input {
        P::Click { x, y, button: b } => {
            let (pos, b) = (egui::pos2(x, y), button(&b));
            vec![
                vec![egui::Event::PointerMoved(pos)],
                vec![press(pos, b, true)],
                vec![press(pos, b, false)],
            ]
        }
        P::DoubleClick { x, y, button: b } => {
            let (pos, b) = (egui::pos2(x, y), button(&b));
            vec![
                vec![egui::Event::PointerMoved(pos)],
                vec![press(pos, b, true)],
                vec![press(pos, b, false)],
                vec![press(pos, b, true)],
                vec![press(pos, b, false)],
            ]
        }
        P::MoveMouse { x, y } => vec![vec![egui::Event::PointerMoved(egui::pos2(x, y))]],
        P::Drag {
            start_x,
            start_y,
            end_x,
            end_y,
            button: b,
        } => {
            let (a, z, b) = (
                egui::pos2(start_x, start_y),
                egui::pos2(end_x, end_y),
                button(&b),
            );
            let mid = a + (z - a) * 0.5;
            vec![
                vec![egui::Event::PointerMoved(a)],
                vec![press(a, b, true)],
                vec![egui::Event::PointerMoved(mid)],
                vec![egui::Event::PointerMoved(z)],
                vec![press(z, b, false)],
            ]
        }
        P::Scroll {
            x,
            y,
            delta_x,
            delta_y,
        } => vec![
            vec![egui::Event::PointerMoved(egui::pos2(x, y))],
            vec![egui::Event::MouseWheel {
                unit: egui::MouseWheelUnit::Point,
                delta: egui::vec2(delta_x, delta_y),
                phase: egui::TouchPhase::Move,
                source: egui::MouseWheelSource::Unknown,
                modifiers: egui::Modifiers::NONE,
            }],
        ],
        P::Keyboard { key } => vec![key_events(&key)],
    }
}

#[cfg_attr(
    all(not(feature = "mcp"), not(test)),
    expect(dead_code, reason = "only the mcp feature and the tests call it")
)]
/// Named keys: egui's names plus the X11 / xdotool spellings agents use.
fn named_key(name: &str) -> Option<egui::Key> {
    let lower = name.to_ascii_lowercase();
    let alias = match lower.as_str() {
        "return" | "kp_enter" => "Enter",
        "backspace" | "back_space" => "Backspace",
        "esc" => "Escape",
        "del" => "Delete",
        "ins" => "Insert",
        "up" => "ArrowUp",
        "down" => "ArrowDown",
        "left" => "ArrowLeft",
        "right" => "ArrowRight",
        "page_up" | "prior" | "pgup" => "PageUp",
        "page_down" | "next" | "pgdn" => "PageDown",
        "space" => "Space",
        _ => "",
    };
    if !alias.is_empty() {
        return egui::Key::from_name(alias);
    }
    // Only multi-letter names here: a single character is text.
    if name.chars().count() < 2 {
        return None;
    }
    egui::Key::from_name(name).or_else(|| {
        // Case-insensitive match on egui's own names ("enter", "pageup", "f5").
        egui::Key::ALL
            .iter()
            .copied()
            .find(|k| k.name().eq_ignore_ascii_case(name))
    })
}

/// One `keyboard_input` value as this frame's events:
/// * `ctrl+a`, `shift+Tab`, `ctrl+shift+z`: a key with modifiers
///   (`ctrl`/`control`, `shift`, `alt`, `cmd`/`super`/`meta`);
/// * a key name (`Enter`, `Tab`, `BackSpace`, `ArrowLeft`, `F5`, `space`):
///   that key (space also types a space);
/// * anything else is typed as text, so `a`, `&` or `hello world` type
///   themselves; prefix `text:` to type a word that is also a key name.
#[cfg_attr(
    all(not(feature = "mcp"), not(test)),
    expect(dead_code, reason = "only the mcp feature and the tests call it")
)]
pub fn key_events(key: &str) -> Vec<egui::Event> {
    let pressed_and_released = |k: egui::Key, modifiers: egui::Modifiers| {
        [true, false]
            .map(|pressed| egui::Event::Key {
                key: k,
                physical_key: Some(k),
                pressed,
                repeat: false,
                modifiers,
            })
            .to_vec()
    };
    if let Some(text) = key.strip_prefix("text:") {
        return vec![egui::Event::Text(text.to_string())];
    }
    // Modifier combos.
    let combo =
        key.len() > 2 && (key.ends_with("++") || (key.contains('+') && !key.ends_with('+')));
    if combo {
        let (mods, last) = match key.strip_suffix("++") {
            Some(m) => (m, "+"),
            None => key.rsplit_once('+').unwrap_or(("", key)),
        };
        let mut m = egui::Modifiers::NONE;
        let mut ok = !mods.is_empty();
        for part in mods.split('+') {
            match part.to_ascii_lowercase().as_str() {
                "ctrl" | "control" => {
                    m.ctrl = true;
                    m.command = true;
                }
                "shift" => m.shift = true,
                "alt" | "option" => m.alt = true,
                "cmd" | "command" | "super" | "meta" | "win" => {
                    m.mac_cmd = true;
                    m.command = true;
                }
                _ => ok = false,
            }
        }
        let k = named_key(last).or_else(|| {
            let mut chars = last.chars();
            match (chars.next(), chars.next()) {
                (Some(c), None) => egui::Key::from_name(&c.to_ascii_uppercase().to_string())
                    .or_else(|| egui::Key::from_name(&c.to_string())),
                _ => None,
            }
        });
        if let (true, Some(k)) = (ok, k) {
            // egui-winit turns these shortcuts into clipboard events.
            if m.command && !m.shift && !m.alt {
                match k {
                    egui::Key::C => return vec![egui::Event::Copy],
                    egui::Key::X => return vec![egui::Event::Cut],
                    _ => {}
                }
            }
            return pressed_and_released(k, m);
        }
    }
    if let Some(k) = named_key(key) {
        let mut events = pressed_and_released(k, egui::Modifiers::NONE);
        if k == egui::Key::Space {
            events.push(egui::Event::Text(" ".into()));
        }
        return events;
    }
    // Text: a single character also presses its key, as a keyboard would.
    let mut events = Vec::new();
    let mut chars = key.chars();
    if let (Some(c), None) = (chars.next(), chars.next())
        && let Some(k) = egui::Key::from_name(&c.to_ascii_uppercase().to_string())
            .filter(|_| c.is_ascii_alphanumeric())
    {
        let modifiers = if c.is_ascii_uppercase() {
            egui::Modifiers::SHIFT
        } else {
            egui::Modifiers::NONE
        };
        events.push(egui::Event::Key {
            key: k,
            physical_key: Some(k),
            pressed: true,
            repeat: false,
            modifiers,
        });
        events.push(egui::Event::Text(key.to_string()));
        events.push(egui::Event::Key {
            key: k,
            physical_key: Some(k),
            pressed: false,
            repeat: false,
            modifiers,
        });
        return events;
    }
    vec![egui::Event::Text(key.to_string())]
}

/// A compressed RGBA PNG. The MCP protocol caps a message at 1 MB, which
/// an uncompressed 1440x900 screenshot (~5 MB) would exceed.
#[cfg(feature = "mcp")]
pub fn compressed_png(w: u32, h: u32, rgba: &[u8]) -> Vec<u8> {
    crate::util::encode_png(w, h, rgba)
}

#[cfg(not(feature = "mcp"))]
impl Mcp {
    pub fn for_app() -> Self {
        Mcp
    }
    #[cfg(test)]
    pub fn is_running(&self) -> bool {
        false
    }
    pub fn inject(&self, _ctx: &egui::Context, _raw: &mut egui::RawInput) {}
    pub fn begin_frame(&self) {}
    pub fn frame(&self, _ctx: &egui::Context) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(ev: &[egui::Event]) -> String {
        ev.iter()
            .filter_map(|e| {
                if let egui::Event::Text(t) = e {
                    Some(t.as_str())
                } else {
                    None
                }
            })
            .collect()
    }

    fn key(ev: &[egui::Event]) -> Option<(egui::Key, egui::Modifiers)> {
        ev.iter().find_map(|e| {
            if let egui::Event::Key {
                key,
                pressed: true,
                modifiers,
                ..
            } = e
            {
                Some((*key, *modifiers))
            } else {
                None
            }
        })
    }

    #[test]
    fn characters_and_strings_type_text() {
        assert_eq!(text(&key_events("a")), "a");
        assert_eq!(key(&key_events("a")).map(|k| k.0), Some(egui::Key::A));
        assert_eq!(text(&key_events("&")), "&");
        assert_eq!(text(&key_events(" ")), " ");
        assert_eq!(text(&key_events("a b&c")), "a b&c");
        assert_eq!(
            text(&key_events("ampersand")),
            "ampersand",
            "not a key name: typed"
        );
        assert_eq!(text(&key_events("text:Enter")), "Enter");
        assert_eq!(text(&key_events("+")), "+");
    }

    #[test]
    fn key_names_press_keys() {
        for (name, k) in [
            ("Enter", egui::Key::Enter),
            ("Return", egui::Key::Enter),
            ("BackSpace", egui::Key::Backspace),
            ("backspace", egui::Key::Backspace),
            ("Tab", egui::Key::Tab),
            ("End", egui::Key::End),
            ("Page_Up", egui::Key::PageUp),
            ("F5", egui::Key::F5),
            ("left", egui::Key::ArrowLeft),
        ] {
            assert_eq!(key(&key_events(name)).map(|x| x.0), Some(k), "{name}");
            assert_eq!(text(&key_events(name)), "", "{name} types nothing");
        }
        assert_eq!(text(&key_events("space")), " ", "space types a space");
    }

    #[test]
    fn combos_carry_modifiers() {
        let (k, m) = key(&key_events("ctrl+a")).unwrap();
        assert_eq!(k, egui::Key::A);
        assert!(m.ctrl && m.command && !m.shift);
        let (k, m) = key(&key_events("shift+Tab")).unwrap();
        assert_eq!(k, egui::Key::Tab);
        assert!(m.shift);
        assert!(matches!(key_events("ctrl+c")[..], [egui::Event::Copy]));
        assert_eq!(
            key(&key_events("ctrl+shift+z")).map(|x| (x.0, x.1.shift)),
            Some((egui::Key::Z, true))
        );
    }

    #[cfg(feature = "mcp")]
    #[test]
    fn mcp_frame_poll_drains_queued_commands() {
        let mcp = Mcp::idle_for_test();
        mcp.queue_for_test(egui_mcp_client::PendingInput::Click {
            x: 8.0,
            y: 9.0,
            button: egui_mcp_client::MouseButton::Left,
        });
        mcp.queue_for_test(egui_mcp_client::PendingInput::MoveMouse { x: 3.0, y: 4.0 });
        let ctx = egui::Context::default();
        // Run inside an active Tokio runtime so any accidental `block_on`
        // inside `begin_frame`, `inject`, or `frame` would panic immediately.
        let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
        let frames = rt.block_on(async {
            std::iter::repeat_with(|| {
                mcp.begin_frame();
                let mut raw = egui::RawInput::default();
                mcp.inject(&ctx, &mut raw);
                mcp.frame(&ctx);
                raw.events
            })
            .take(4)
            .collect::<Vec<_>>()
        });
        assert!(
            matches!(frames[0].as_slice(), [egui::Event::PointerMoved(p)] if p.x == 8.0 && p.y == 9.0),
            "first staged step of the click, got {:?}",
            frames[0]
        );
        assert!(matches!(
            frames[1].as_slice(),
            [egui::Event::PointerButton { pressed: true, .. }]
        ));
        assert!(matches!(
            frames[2].as_slice(),
            [egui::Event::PointerButton { pressed: false, .. }]
        ));
        assert!(
            matches!(frames[3].as_slice(), [egui::Event::PointerMoved(p)] if p.x == 3.0 && p.y == 4.0),
            "the command queued behind the click, got {:?}",
            frames[3]
        );
    }

    #[cfg(all(unix, feature = "mcp"))]
    #[test]
    fn mcp_unix_socket_file_mode_is_0600() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "webprobe-mcp-sock-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let _cleanup = RmDir(dir.clone());
        let path = dir.join("egui-mcp.sock");
        let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
        let listener = rt
            .block_on(egui_mcp_client::bind_listener(&path))
            .expect("bind test socket");
        let mode = std::fs::metadata(&path)
            .expect("socket metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "egui-mcp socket must be owner-only");
        drop(listener);
    }

    /// #569: the socket the app bound is removed when the app exits.
    #[cfg(all(unix, feature = "mcp"))]
    #[test]
    fn mcp_socket_is_unlinked_when_the_app_exits() {
        let dir = std::env::temp_dir().join(format!(
            "webprobe-mcp-exit-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let _cleanup = RmDir(dir.clone());
        let path = dir.join("egui-mcp.sock");
        let mcp = Mcp::serving_for_test(&path);
        assert!(path.exists(), "the app bound its socket");
        drop(mcp);
        assert!(!path.exists(), "the socket file is gone after exit");
    }

    /// #585: an app that exits right after start, while another instance
    /// owns the socket, must not delete that instance's socket. The hook
    /// knows at construction that the bind failed, so there is no window.
    #[cfg(all(unix, feature = "mcp"))]
    #[test]
    fn mcp_instance_exiting_at_startup_keeps_the_running_instances_socket() {
        let dir = std::env::temp_dir().join(format!(
            "webprobe-mcp-startup-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let _cleanup = RmDir(dir.clone());
        let path = dir.join("egui-mcp.sock");
        let first = Mcp::serving_for_test(&path);
        // The second instance fails to bind and is dropped at once.
        drop(Mcp::serving_for_test(&path));
        assert!(path.exists(), "the running instance keeps its socket file");
        std::os::unix::net::UnixStream::connect(&path)
            .expect("the running instance still accepts connections");
        drop(first);
        assert!(!path.exists(), "the owner still cleans up on its own exit");
    }

    /// #585: removal is identity-checked, so a socket a third party rebound
    /// at the path after our bind is not ours to unlink.
    #[cfg(all(unix, feature = "mcp"))]
    #[test]
    fn mcp_exit_keeps_a_socket_rebound_at_the_path() {
        let dir = std::env::temp_dir().join(format!(
            "webprobe-mcp-rebind-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let _cleanup = RmDir(dir.clone());
        let path = dir.join("egui-mcp.sock");
        let mcp = Mcp::serving_for_test(&path);
        // Move our socket aside (its inode stays alive), then bind another
        // at the same path: a different file.
        std::fs::rename(&path, dir.join("ours.sock")).expect("move ours aside");
        let other =
            std::os::unix::net::UnixListener::bind(&path).expect("third party binds the path");
        drop(mcp);
        assert!(path.exists(), "a rebound socket is left alone");
        drop(other);
    }

    /// #569: only a socket is removed, and the private fallback dir goes
    /// only when empty.
    #[cfg(all(unix, feature = "mcp"))]
    #[test]
    fn mcp_remove_socket_leaves_other_files_and_cleans_the_private_dir() {
        let dir = std::env::temp_dir().join(format!(
            "webprobe-mcp-rm-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let _cleanup = RmDir(dir.clone());
        let path = dir.join("egui-mcp.sock");
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::write(&path, b"not a socket").expect("file");
        remove_socket(&path, &path);
        assert!(path.exists(), "a regular file is not removed");
        assert!(dir.exists(), "a non-empty private dir is kept");
        std::fs::remove_file(&path).expect("rm file");
        let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
        let listener = rt
            .block_on(egui_mcp_client::bind_listener(&path))
            .expect("bind test socket");
        drop(listener);
        remove_socket(&path, &path);
        assert!(!path.exists());
        assert!(!dir.exists(), "the empty private dir is removed");
    }

    #[cfg(all(unix, feature = "mcp"))]
    #[test]
    fn mcp_private_runtime_dir_mode_is_0700() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "webprobe-mcp-dir-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let _cleanup = RmDir(dir.clone());
        egui_mcp_client::restrict_to_owner_dir(&dir).expect("chmod private dir");
        let mode = std::fs::metadata(&dir)
            .expect("dir metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);
    }

    #[cfg(feature = "mcp")]
    #[test]
    fn mcp_socket_path_keeps_server_resolution() {
        use std::ffi::OsStr;
        use std::path::PathBuf;
        assert_eq!(
            egui_mcp_client::resolve_socket_path(
                Some(OsStr::new("/tmp/override.sock")),
                Some(OsStr::new("/run/user/1")),
                Some(OsStr::new("/home/a")),
                4,
            ),
            PathBuf::from("/tmp/override.sock")
        );
        assert_eq!(
            egui_mcp_client::resolve_socket_path(
                None,
                Some(OsStr::new("/run/user/1")),
                Some(OsStr::new("/home/a")),
                4,
            ),
            PathBuf::from("/run/user/1/egui-mcp.sock")
        );
        assert_eq!(
            egui_mcp_client::resolve_socket_path(None, None, Some(OsStr::new("/home/a")), 4),
            PathBuf::from("/home/a/.local/state/egui-mcp/egui-mcp.sock")
        );
    }

    #[cfg(all(unix, feature = "mcp"))]
    struct RmDir(std::path::PathBuf);

    #[cfg(all(unix, feature = "mcp"))]
    impl Drop for RmDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}
