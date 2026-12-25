//! Whether the desktop is in its light or its dark mode (#2103).
//!
//! On Windows and macOS the window system says so and egui passes it on. On
//! Linux it does not: there the desktop's settings portal is asked, and then
//! tells of every change. Without an answer the theme is the one the user
//! has chosen.

use std::sync::atomic::{AtomicU8, Ordering};

use crate::theme::Palette;

/// 0 not known, 1 dark, 2 light.
static SYSTEM: AtomicU8 = AtomicU8::new(0);

/// The desktop's mode, when it is known.
pub fn palette() -> Option<Palette> {
    match SYSTEM.load(Ordering::Relaxed) {
        1 => Some(Palette::Dark),
        2 => Some(Palette::Light),
        _ => None,
    }
}

fn set(dark: bool) {
    SYSTEM.store(if dark { 1 } else { 2 }, Ordering::Relaxed);
}

/// Take what the window system reported, if it did. Called every frame.
pub fn from_window(ctx: &egui::Context) {
    if let Some(theme) = ctx.system_theme() {
        set(theme == egui::Theme::Dark);
    }
}

/// Ask the desktop and follow its changes, on a thread of its own.
#[cfg(target_os = "linux")]
pub fn watch(ctx: &egui::Context) {
    let ctx = ctx.clone();
    let watching = std::thread::Builder::new()
        .name("system-theme".into())
        .spawn(move || {
            // No session bus or no portal: a desktop without the setting.
            let followed = zbus::blocking::Connection::session().and_then(|bus| {
                portal::follow(&bus, |dark| {
                    set(dark);
                    ctx.request_repaint();
                })
            });
            if let Err(why) = followed {
                tracing::debug!(target: "webprobe", "The desktop does not tell its light or dark mode: {why}");
            }
        });
    if let Err(why) = watching {
        tracing::debug!(target: "webprobe", "The desktop's light or dark mode is not followed: {why}");
    }
}

#[cfg(not(target_os = "linux"))]
pub fn watch(_: &egui::Context) {}

/// The XDG desktop portal's settings interface.
#[cfg(target_os = "linux")]
mod portal {
    use zbus::zvariant::{OwnedValue, Value};

    const NAMESPACE: &str = "org.freedesktop.appearance";
    const KEY: &str = "color-scheme";

    /// Call `tell` with whether the desktop is dark, now and at each change.
    /// Returns only when the desktop cannot say.
    pub(super) fn follow(
        bus: &zbus::blocking::Connection,
        tell: impl Fn(bool),
    ) -> zbus::Result<()> {
        let settings = zbus::blocking::Proxy::new(
            bus,
            "org.freedesktop.portal.Desktop",
            "/org/freedesktop/portal/desktop",
            "org.freedesktop.portal.Settings",
        )?;
        // Before the question, so that no change falls between the two.
        let changes = settings.receive_signal("SettingChanged")?;
        // Portals from before 2023 have only Read.
        let now: OwnedValue = settings
            .call("ReadOne", &(NAMESPACE, KEY))
            .or_else(|_| settings.call("Read", &(NAMESPACE, KEY)))?;
        if let Some(dark) = is_dark(&now) {
            tell(dark);
        }
        for change in changes {
            let body = change.body();
            if let Ok((NAMESPACE, KEY, value)) = body.deserialize::<(&str, &str, Value<'_>)>()
                && let Some(dark) = is_dark(&value)
            {
                tell(dark);
            }
        }
        Ok(())
    }

    /// 1 is dark and 2 is light. 0, no preference, is what GNOME has in its
    /// light mode.
    pub(super) fn is_dark(value: &Value<'_>) -> Option<bool> {
        match value {
            Value::U32(scheme) => Some(*scheme == 1),
            // Read wraps the value once more.
            Value::Value(inner) => is_dark(inner),
            _ => None,
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::io::{BufRead as _, BufReader};
    use std::process::{Child, Command, Stdio};
    use std::time::Duration;

    use super::portal::{follow, is_dark};
    use zbus::zvariant::Value;

    const PATH: &str = "/org/freedesktop/portal/desktop";
    const NAME: &str = "org.freedesktop.portal.Desktop";

    /// A desktop in its dark mode, whose portal is an old one: only Read.
    struct Desktop;

    #[zbus::interface(name = "org.freedesktop.portal.Settings")]
    impl Desktop {
        fn read(&self, namespace: &str, key: &str) -> Value<'static> {
            assert_eq!(
                (namespace, key),
                ("org.freedesktop.appearance", "color-scheme")
            );
            Value::Value(Box::new(Value::U32(1)))
        }
    }

    struct Bus(Child);

    impl Drop for Bus {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    fn the_desktops_mode_is_read_and_followed() {
        let started = Command::new("dbus-daemon")
            .args(["--session", "--nofork", "--nopidfile", "--print-address"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn();
        let Ok(mut child) = started else {
            eprintln!("SKIP: no dbus-daemon here");
            return;
        };
        let out = child.stdout.take().unwrap();
        let _bus = Bus(child);
        let mut address = String::new();
        BufReader::new(out).read_line(&mut address).unwrap();
        let connect = || zbus::blocking::connection::Builder::address(address.trim()).unwrap();
        let desktop = connect()
            .name(NAME)
            .unwrap()
            .serve_at(PATH, Desktop)
            .unwrap()
            .build()
            .unwrap();
        let app = connect().build().unwrap();
        let (told, heard) = std::sync::mpsc::channel();
        std::thread::spawn(move || follow(&app, |dark| told.send(dark).unwrap()));
        let next = || heard.recv_timeout(Duration::from_secs(20)).unwrap();
        assert!(next(), "the mode at the start");
        let change = |namespace: &str, scheme: u32| {
            let body = (namespace, "color-scheme", Value::U32(scheme));
            let interface = "org.freedesktop.portal.Settings";
            let to: Option<&str> = None;
            desktop
                .emit_signal(to, PATH, interface, "SettingChanged", &body)
                .unwrap();
        };
        change("org.example.other", 1);
        change("org.freedesktop.appearance", 0);
        assert!(!next(), "another setting is passed over");
        change("org.freedesktop.appearance", 1);
        assert!(next());
    }

    #[test]
    fn the_portals_colour_scheme_is_read() {
        assert_eq!(is_dark(&Value::U32(1)), Some(true));
        assert_eq!(is_dark(&Value::U32(2)), Some(false));
        assert_eq!(is_dark(&Value::U32(0)), Some(false));
        let wrapped = Value::Value(Box::new(Value::U32(1)));
        assert_eq!(is_dark(&wrapped), Some(true));
        assert_eq!(is_dark(&Value::from("dark")), None);
    }
}
