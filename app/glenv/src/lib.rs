//! Choose a renderer path that works on this machine before any window or GL
//! code runs.
//!
//! Root cause of "the window never appears" on WSL2 (found 2026-11-15 with a
//! controlled run matrix on Xvfb: Mesa 26.1.6, winit 0.30, glutin 0.32):
//!
//! 1. `LIBGL_ALWAYS_INDIRECT=1` (typically left in a shell rc from the VcXsrv-on-
//!    Windows era) forces indirect GLX. X.Org, Xvfb and Xwayland ship with
//!    indirect GLX disabled, so the direct FBConfig glutin asks for is rejected:
//!    `GLXBadFBConfig`.
//! 2. WSL2 exposes `/dev/dxg`, not a DRM render node. Without one, Mesa's hardware
//!    path falls through to zink and dies with `ZINK: failed to choose pdev` /
//!    `egl: failed to create dri2 screen`, so glutin gets no config at all. WSLg's
//!    weston has no GBM interfaces either, so winit's Wayland-first choice is a
//!    dead end as well.
//!
//! With no render node we ask Mesa for software rendering and make winit take
//! X11: winit 0.30 picks Wayland whenever `WAYLAND_DISPLAY` is set, and the old
//! `WINIT_UNIX_BACKEND` switch no longer exists. Anything the user set explicitly
//! wins, and `WEBPROBE_GL=native` skips every edit.
//!
//! Software rendering is not enough for a smooth UI, though (measured
//! 2026-12-21 on WSLg): llvmpipe draws each frame on the CPU and XWayland
//! copies it to the screen with `XPutImage`, which held Proxy history at about
//! 15 frames a second while scrolling. WSL2 does have a GPU path: Mesa's d3d12
//! driver over `/dev/dxg`. It is reachable through EGL on WSLg's Wayland socket
//! (not through XWayland, which has no DRI3), and Mesa only picks it when
//! `GALLIUM_DRIVER=d3d12` is set. So when `/dev/dxg` and the d3d12 driver are
//! there and a Wayland display is set, the window stays on Wayland and Mesa is
//! pointed at d3d12. WSLg's socket lives in `/mnt/wslg/runtime-dir`; when
//! `XDG_RUNTIME_DIR` points somewhere without it, it is pointed there. If that
//! window cannot be created, the software retry below takes over.
//!
//! The edits are for this process and its window only. [`apply`] returns what
//! they replaced, so child processes can be given the user's own values, and
//! the software retry starts from those as well: it then undoes this module's
//! choices and never the user's (#1682).

use std::ffi::OsString;
use std::sync::OnceLock;

/// The variables [`apply`] changed, with their values before.
static ORIGINALS: OnceLock<Vec<(&'static str, Option<OsString>)>> = OnceLock::new();

/// Set in the copy that [`reexec_with_software_gl`] starts.
const RETRY: &str = "WEBPROBE_GL_RETRY";

/// Environment edits to make before the window is created.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Plan {
    pub unset: Vec<&'static str>,
    pub set: Vec<(&'static str, &'static str)>,
}

/// What the machine offers, read from `/dev` and the file system by [`apply`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Host {
    /// A DRM render node (`/dev/dri/renderD*`).
    pub render_node: bool,
    /// WSL2's GPU: `/dev/dxg` and Mesa's d3d12 driver.
    pub wsl_gpu: bool,
    /// Where the Wayland socket is when `XDG_RUNTIME_DIR` does not hold it
    /// (WSLg keeps it in [`WSLG_RUNTIME_DIR`]).
    pub wayland_runtime: Option<&'static str>,
}

/// WSLg's runtime directory, which holds its Wayland socket.
pub const WSLG_RUNTIME_DIR: &str = "/mnt/wslg/runtime-dir";

/// Decide the edits. Pure, so the policy is testable without touching the real
/// process environment or `/dev`.
pub fn plan(has_render_node: bool, env: impl Fn(&str) -> Option<String>) -> Plan {
    plan_for(
        Host {
            render_node: has_render_node,
            ..Host::default()
        },
        env,
    )
}

/// [`plan`] with everything [`Host`] knows about the machine.
pub fn plan_for(host: Host, env: impl Fn(&str) -> Option<String>) -> Plan {
    let mut plan = Plan::default();
    if env("WEBPROBE_GL").as_deref() == Some("native") {
        return plan;
    }
    let is_set = |name: &str| env(name).is_some_and(|value| !value.is_empty());
    // The software retry: whatever the machine seems to offer did not work.
    let host = if env(RETRY).is_some() {
        Host::default()
    } else {
        host
    };

    // glutin only ever asks for direct contexts, so this can never help.
    if env("LIBGL_ALWAYS_INDIRECT").is_some() {
        plan.unset.push("LIBGL_ALWAYS_INDIRECT");
    }

    // WSL2's GPU, through EGL on Wayland (see the module comment). A
    // render node does not rule it out: some WSL kernels expose one that
    // Mesa cannot use (it falls through to zink, then to software).
    if host.wsl_gpu && is_set("WAYLAND_DISPLAY") && env("LIBGL_ALWAYS_SOFTWARE").is_none() {
        if !is_set("GALLIUM_DRIVER") {
            plan.set.push(("GALLIUM_DRIVER", "d3d12"));
        }
        if let Some(dir) = host.wayland_runtime {
            plan.set.push(("XDG_RUNTIME_DIR", dir));
        }
        return plan;
    }

    if !host.render_node {
        if !is_set("LIBGL_ALWAYS_SOFTWARE") {
            plan.set.push(("LIBGL_ALWAYS_SOFTWARE", "1"));
        }
        // Only leave Wayland when X11 is actually there to fall back to.
        if is_set("DISPLAY") {
            for name in ["WAYLAND_DISPLAY", "WAYLAND_SOCKET"] {
                if is_set(name) {
                    plan.unset.push(name);
                }
            }
        }
    }
    plan
}

/// Apply the plan to this process. Call first thing in `main`, before any thread
/// exists: editing the environment is not thread safe. Returns the variables
/// changed, with their values before (`None`: not set).
pub fn apply() -> Vec<(&'static str, Option<OsString>)> {
    let env = |name: &str| std::env::var(name).ok();
    let host = Host {
        render_node: has_render_node(),
        wsl_gpu: has_wsl_gpu(),
        wayland_runtime: wayland_runtime(&env),
    };
    let plan = plan_for(host, env);
    let originals: Vec<_> = plan
        .unset
        .iter()
        .chain(plan.set.iter().map(|(name, _)| name))
        .map(|name| (*name, std::env::var_os(name)))
        .collect();
    let _ = ORIGINALS.set(originals.clone());
    for name in &plan.unset {
        // SAFETY: main calls apply first, before signal setup, workers or window libraries.
        unsafe { std::env::remove_var(name) };
    }
    for (name, value) in &plan.set {
        // SAFETY: main calls apply first, before signal setup, workers or window libraries.
        unsafe { std::env::set_var(name, value) };
    }
    if !plan.unset.is_empty() || !plan.set.is_empty() {
        tracing::info!(target: "webprobe", event_code = "ui.renderer.adjusted", "Renderer environment adjusted; WEBPROBE_GL=native disables this");
    }
    originals
}

/// Second chance for the render-node guess. A node can exist and still be
/// unusable from the X server the window lands on (seen 2026-11-17: a kernel
/// that exposes `/dev/dri/renderD128` under WSL, and Xvfb, which has no DRI;
/// Mesa falls through to zink and glutin fails with "provided native window
/// is not supported"). Whether one restart on software GL can help: not when
/// the user chose the GL path, when software GL was in use already, or when
/// this is the restarted copy. The copy sees [`RETRY`] and plans as if there
/// were no GPU at all.
pub fn may_retry(env: impl Fn(&str) -> Option<String>) -> bool {
    env("WEBPROBE_GL").as_deref() != Some("native")
        && env(RETRY).is_none()
        && env("LIBGL_ALWAYS_SOFTWARE").is_none_or(|v| v.is_empty())
}

/// Replace this process with a fresh copy on software GL, when
/// [`may_retry`] allows it. Returns only if it does not apply or the exec
/// failed. Sockets and files are close-on-exec, so the new copy rebinds the
/// proxy listener; the caller removes its session marker first.
#[cfg(unix)]
pub fn reexec_with_software_gl() {
    use std::os::unix::process::CommandExt;
    if !may_retry(|name| std::env::var(name).ok()) {
        return;
    }
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    tracing::warn!(target: "webprobe", event_code = "ui.renderer.retry", "Window unavailable on hardware GL; restarting once with software GL");
    let mut cmd = std::process::Command::new(exe);
    cmd.args(std::env::args_os().skip(1));
    for (name, value) in ORIGINALS.get().into_iter().flatten() {
        match value {
            Some(value) => cmd.env(name, value),
            None => cmd.env_remove(name),
        };
    }
    cmd.env(RETRY, "1");
    let _err = cmd.exec();
    tracing::error!(target: "webprobe", event_code = "ui.renderer.restart_failed", "Renderer restart failed");
}

#[cfg(not(unix))]
pub fn reexec_with_software_gl() {}

/// The names a library may have, and the Debian package it is in.
#[cfg(target_os = "linux")]
type Library = (&'static [&'static str], &'static str);

/// What the window crates load for an X11 window.
#[cfg(target_os = "linux")]
const X11: &[Library] = &[
    (&["libX11.so.6"], "libx11-6"),
    (&["libX11-xcb.so.1"], "libx11-xcb1"),
    (&["libXcursor.so.1"], "libxcursor1"),
    (&["libXi.so.6"], "libxi6"),
    (&["libxkbcommon.so.0"], "libxkbcommon0"),
    (&["libxkbcommon-x11.so.0"], "libxkbcommon-x11-0"),
    (&["libGL.so.1", "libEGL.so.1"], "libgl1"),
];

/// What they load for a Wayland window.
#[cfg(target_os = "linux")]
const WAYLAND: &[Library] = &[
    (&["libxkbcommon.so.0"], "libxkbcommon0"),
    (&["libEGL.so.1"], "libegl1"),
];

/// What to tell the user when a library the window needs is not installed.
/// Without this the program ends in a panic that names one of them (#1774).
#[cfg(target_os = "linux")]
pub fn missing_libraries() -> Option<String> {
    let is_set = |name: &str| std::env::var_os(name).is_some_and(|v| !v.is_empty());
    // As winit chooses.
    let needed = if is_set("WAYLAND_DISPLAY") || is_set("WAYLAND_SOCKET") {
        WAYLAND
    } else if is_set("DISPLAY") {
        X11
    } else {
        return None;
    };
    say_missing(needed, |name| {
        // SAFETY: these are the libraries the window is about to load anyway.
        let Ok(library) = (unsafe { libloading::Library::new(name) }) else {
            return false;
        };
        // Stays loaded: a GL library does not always survive being unloaded.
        std::mem::forget(library);
        true
    })
}

/// Other platforms come with what the window needs.
#[cfg(not(target_os = "linux"))]
pub fn missing_libraries() -> Option<String> {
    None
}

#[cfg(target_os = "linux")]
fn say_missing(needed: &[Library], loads: impl Fn(&str) -> bool) -> Option<String> {
    let missing: Vec<&Library> = needed
        .iter()
        .filter(|(names, _)| !names.iter().any(|name| loads(name)))
        .collect();
    if missing.is_empty() {
        return None;
    }
    let names: Vec<&str> = missing.iter().map(|(names, _)| names[0]).collect();
    let packages: Vec<&str> = missing.iter().map(|(_, package)| *package).collect();
    Some(format!(
        "WebProbe cannot open its window. These system libraries are not installed: {}\nOn Debian and Ubuntu: sudo apt install {}\nwebprobe-headless works without them.",
        names.join(", "),
        packages.join(" ")
    ))
}

#[cfg(target_os = "linux")]
fn has_render_node() -> bool {
    std::fs::read_dir("/dev/dri")
        .map(|dir| {
            dir.flatten()
                .any(|entry| entry.file_name().to_string_lossy().starts_with("renderD"))
        })
        .unwrap_or(false)
}

/// Other platforms have their own GL stack: leave it alone.
#[cfg(not(target_os = "linux"))]
fn has_render_node() -> bool {
    true
}

#[cfg(target_os = "linux")]
fn has_wsl_gpu() -> bool {
    use std::path::Path;
    Path::new("/dev/dxg").exists()
        && [
            "/usr/lib/x86_64-linux-gnu/dri",
            "/usr/lib/aarch64-linux-gnu/dri",
            "/usr/lib64/dri",
            "/usr/lib/dri",
        ]
        .iter()
        .any(|dir| Path::new(dir).join("d3d12_dri.so").exists())
}

#[cfg(not(target_os = "linux"))]
fn has_wsl_gpu() -> bool {
    false
}

/// [`WSLG_RUNTIME_DIR`] when the Wayland socket named by `WAYLAND_DISPLAY` is
/// there and not in `XDG_RUNTIME_DIR`.
fn wayland_runtime(env: &impl Fn(&str) -> Option<String>) -> Option<&'static str> {
    use std::path::Path;
    let display = env("WAYLAND_DISPLAY").filter(|d| !d.is_empty())?;
    if Path::new(&display).is_absolute() {
        return None;
    }
    let found = |dir: &str| Path::new(dir).join(&display).exists();
    if env("XDG_RUNTIME_DIR").is_some_and(|dir| found(&dir)) {
        return None;
    }
    found(WSLG_RUNTIME_DIR).then_some(WSLG_RUNTIME_DIR)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> + use<> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |name| map.get(name).cloned()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_missing_library_is_named_with_its_package() {
        assert_eq!(say_missing(X11, |_| true), None);
        // One of the two GL libraries is enough.
        assert_eq!(say_missing(X11, |name| name != "libGL.so.1"), None);
        let said = say_missing(X11, |name| !name.contains("xkbcommon")).unwrap();
        assert!(said.contains("not installed: libxkbcommon.so.0, libxkbcommon-x11.so.0\n"));
        assert!(said.contains("sudo apt install libxkbcommon0 libxkbcommon-x11-0\n"));
    }

    #[test]
    fn unusable_render_node_gets_one_software_retry() {
        let user = [("DISPLAY", ":97"), ("WAYLAND_DISPLAY", "wayland-0")];
        assert!(may_retry(env(&user)));
        assert!(!may_retry(env(&[(RETRY, "1")])), "only once");
        assert!(
            !may_retry(env(&[("LIBGL_ALWAYS_SOFTWARE", "1")])),
            "already software"
        );
        assert!(
            !may_retry(env(&[("WEBPROBE_GL", "native")])),
            "user's choice"
        );
        // The restarted copy has the user's environment and the mark: the
        // render node no longer counts.
        let host = Host {
            render_node: true,
            ..Host::default()
        };
        let p = plan_for(host, env(&[user[0], user[1], (RETRY, "1")]));
        assert_eq!(p.set, vec![("LIBGL_ALWAYS_SOFTWARE", "1")]);
        assert_eq!(p.unset, vec!["WAYLAND_DISPLAY"]);
    }

    #[test]
    fn wsl_gpu_stays_on_wayland_with_d3d12() {
        let host = Host {
            wsl_gpu: true,
            wayland_runtime: Some(WSLG_RUNTIME_DIR),
            ..Host::default()
        };
        let p = plan_for(
            host,
            env(&[
                ("DISPLAY", ":0"),
                ("WAYLAND_DISPLAY", "wayland-0"),
                ("LIBGL_ALWAYS_INDIRECT", "1"),
            ]),
        );
        assert_eq!(
            p.set,
            vec![
                ("GALLIUM_DRIVER", "d3d12"),
                ("XDG_RUNTIME_DIR", WSLG_RUNTIME_DIR)
            ]
        );
        assert_eq!(p.unset, vec!["LIBGL_ALWAYS_INDIRECT"]);
        // A driver the user chose, or software GL they asked for, wins.
        let p = plan_for(
            host,
            env(&[
                ("WAYLAND_DISPLAY", "wayland-0"),
                ("GALLIUM_DRIVER", "llvmpipe"),
            ]),
        );
        assert_eq!(p.set, vec![("XDG_RUNTIME_DIR", WSLG_RUNTIME_DIR)]);
        let p = plan_for(
            host,
            env(&[
                ("DISPLAY", ":0"),
                ("WAYLAND_DISPLAY", "wayland-0"),
                ("LIBGL_ALWAYS_SOFTWARE", "1"),
            ]),
        );
        assert_eq!(p.unset, vec!["WAYLAND_DISPLAY"]);
        // No Wayland display: the X11 software path as before.
        let p = plan_for(host, env(&[("DISPLAY", ":0")]));
        assert_eq!(p.set, vec![("LIBGL_ALWAYS_SOFTWARE", "1")]);
        // A render node on a WSL kernel does not stop it.
        let with_node = Host {
            render_node: true,
            ..host
        };
        let p = plan_for(with_node, env(&[("WAYLAND_DISPLAY", "wayland-0")]));
        assert_eq!(
            p.set,
            vec![
                ("GALLIUM_DRIVER", "d3d12"),
                ("XDG_RUNTIME_DIR", WSLG_RUNTIME_DIR)
            ]
        );
    }

    /// The retry drops the d3d12 this module chose (it is not in the user's
    /// environment, which the copy starts from) and keeps one the user set.
    #[test]
    fn the_retry_undoes_only_this_modules_driver() {
        let host = Host {
            wsl_gpu: true,
            wayland_runtime: Some(WSLG_RUNTIME_DIR),
            ..Host::default()
        };
        let user = [("DISPLAY", ":0"), ("WAYLAND_DISPLAY", "wayland-0")];
        let p = plan_for(host, env(&[user[0], user[1], (RETRY, "1")]));
        assert_eq!(p.set, vec![("LIBGL_ALWAYS_SOFTWARE", "1")]);
        let p = plan_for(
            host,
            env(&[user[0], user[1], (RETRY, "1"), ("GALLIUM_DRIVER", "d3d12")]),
        );
        assert_eq!(p.set, vec![("LIBGL_ALWAYS_SOFTWARE", "1")]);
        assert_eq!(p.unset, vec!["WAYLAND_DISPLAY"], "the user's driver stays");
    }

    #[test]
    fn indirect_glx_is_always_dropped() {
        for render_node in [true, false] {
            let p = plan(render_node, env(&[("LIBGL_ALWAYS_INDIRECT", "1")]));
            assert!(
                p.unset.contains(&"LIBGL_ALWAYS_INDIRECT"),
                "render node = {render_node}"
            );
        }
    }

    #[test]
    fn wsl_shape_gets_software_gl_and_x11() {
        // The exact environment that broke the window: WSLg plus a stale indirect flag.
        let p = plan(
            false,
            env(&[
                ("DISPLAY", ":0"),
                ("WAYLAND_DISPLAY", "wayland-0"),
                ("LIBGL_ALWAYS_INDIRECT", "1"),
            ]),
        );
        assert_eq!(p.set, vec![("LIBGL_ALWAYS_SOFTWARE", "1")]);
        assert_eq!(p.unset, vec!["LIBGL_ALWAYS_INDIRECT", "WAYLAND_DISPLAY"]);
    }

    #[test]
    fn a_render_node_keeps_the_hardware_path() {
        let p = plan(
            true,
            env(&[("DISPLAY", ":0"), ("WAYLAND_DISPLAY", "wayland-0")]),
        );
        assert_eq!(p, Plan::default());
    }

    #[test]
    fn wayland_only_session_is_not_pushed_onto_x11() {
        let p = plan(false, env(&[("WAYLAND_DISPLAY", "wayland-0")]));
        assert!(p.unset.is_empty());
        assert_eq!(p.set, vec![("LIBGL_ALWAYS_SOFTWARE", "1")]);
    }

    #[test]
    fn explicit_user_choice_wins() {
        let p = plan(
            false,
            env(&[("LIBGL_ALWAYS_SOFTWARE", "0"), ("DISPLAY", ":0")]),
        );
        assert!(
            p.set.is_empty(),
            "an explicit LIBGL_ALWAYS_SOFTWARE must not be overridden"
        );
    }

    #[test]
    fn native_opt_out_skips_every_edit() {
        let p = plan(
            false,
            env(&[
                ("WEBPROBE_GL", "native"),
                ("LIBGL_ALWAYS_INDIRECT", "1"),
                ("DISPLAY", ":0"),
            ]),
        );
        assert_eq!(p, Plan::default());
    }
}
