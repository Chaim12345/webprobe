//! UI automation through egui-mcp-server (feature `mcp`, on by default).
//!
//! A normal build runs egui-mcp-client's IPC server so an agent can take
//! screenshots, click, type and read the widget tree (the tree comes from
//! AccessKit). `--no-default-features` makes every method a no-op and drops
//! the tokio runtime.

use eframe::egui;

#[cfg(all(feature = "mcp", not(test)))]
pub struct Mcp {
    client: egui_mcp_client::McpClient,
    rt: std::sync::Arc<tokio::runtime::Runtime>,
    /// Clicks are delivered over several frames (move, press, release) like
    /// a real pointer: a widget must be hovered before it can be pressed, and
    /// table rows ignore a move+press+release that arrives in one frame.
    staged: std::cell::RefCell<std::collections::VecDeque<Vec<egui::Event>>>,
    waker_set: std::cell::Cell<bool>,
    /// When this frame's UI started (get_frame_stats reports build time).
    frame_start: std::cell::Cell<Option<std::time::Instant>>,
}

// Tests must not bind the shared IPC socket or spawn the tokio runtime
// (issue #522): under cfg(test) the same `Mcp` name is a no-op stub.
#[cfg(any(not(feature = "mcp"), test))]
pub struct Mcp;

#[cfg(all(feature = "mcp", not(test)))]
impl Mcp {
    pub fn start() -> Self {
        let rt = std::sync::Arc::new(
            tokio::runtime::Runtime::new().expect("tokio runtime for egui-mcp"),
        );
        let client = egui_mcp_client::McpClient::new();
        let server = client.clone();
        rt.spawn(async move {
            if egui_mcp_client::IpcServer::run(server).await.is_err() {
                tracing::warn!(target: "webprobe", event_code = "ui.mcp.unavailable", "UI automation endpoint unavailable");
            }
        });
        Mcp {
            client,
            rt,
            staged: Default::default(),
            waker_set: Default::default(),
            frame_start: Default::default(),
        }
    }

    /// Inputs sent by the agent, merged into the frames' input in the order
    /// they were sent, one step per frame (see `steps`).
    pub fn inject(&self, ctx: &egui::Context, raw: &mut egui::RawInput) {
        let mut staged = self.staged.borrow_mut();
        match self.client.try_take_pending_inputs() {
            Some(inputs) => {
                for input in inputs {
                    staged.extend(steps(input));
                }
            }
            // The server was mid-request: retry on the frame its waker asks for.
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
        self.frame_start.set(Some(std::time::Instant::now()));
    }

    /// Per frame: answer screenshot requests, draw requested highlights.
    pub fn frame(&self, ctx: &egui::Context) {
        if let Some(t0) = self.frame_start.take() {
            self.client.try_record_frame(t0.elapsed());
        }
        // Event-driven: the IPC server wakes the UI when a request arrives
        // (polling with a 100 ms repaint kept a software-rendered window at
        // ~110% CPU while idle).
        if !self.waker_set.get() {
            let c = ctx.clone();
            self.client
                .set_waker(std::sync::Arc::new(move || c.request_repaint()));
            self.waker_set.set(true);
        }
        match self.client.try_take_screenshot_request() {
            Some(true) => {
                let client = self.client.clone();
                let rt = self.rt.clone();
                ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(
                    egui::ScreenshotCallback::new(move |img| {
                        let rgba: Vec<u8> = img.pixels.iter().flat_map(|p| p.to_array()).collect();
                        let png = compressed_png(img.width() as u32, img.height() as u32, &rgba);
                        let c = client.clone();
                        rt.spawn(async move { c.set_screenshot(png).await });
                    }),
                ));
                ctx.request_repaint();
            }
            // The server was mid-request: retry on the next repaint.
            None => ctx.request_repaint(),
            Some(false) => {}
        }
        let highlights = self.client.try_get_highlights();
        if let Some(highlights) = highlights {
            egui_mcp_client::draw_highlights(ctx, &highlights);
        }
    }
}

/// The frames one agent input becomes. Pointer actions are spread over
/// frames like a real pointer (hover, press, release), because a widget must
/// be hovered before it can be pressed and table rows ignore a click that
/// arrives in one frame. Everything shares one queue, so a key sent after a
/// click lands in the field the click focused.
#[cfg(all(feature = "mcp", not(test)))]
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
#[cfg(all(feature = "mcp", not(test)))]
pub fn compressed_png(w: u32, h: u32, rgba: &[u8]) -> Vec<u8> {
    crate::util::encode_png(w, h, rgba)
}

#[cfg(any(not(feature = "mcp"), test))]
impl Mcp {
    pub fn start() -> Self {
        Mcp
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
}
