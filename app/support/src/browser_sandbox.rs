//! Whether a Chromium that WebProbe starts keeps its own sandbox.
//!
//! The crawl, DOM-analysis and screenshot browsers load pages of the target
//! under test, which is the content a browser sandbox exists for. They used
//! to be started with `--no-sandbox` always. The sandbox now stays on unless
//! it cannot work: WebProbe runs as root (Chromium refuses to start), the
//! user asked for it to be off (`WEBPROBE_BROWSER_NO_SANDBOX=1`; Burp's
//! "Allow Burp's browser to run without a sandbox"), or this browser does
//! not start with it on this system. The last is found by trying once per
//! browser binary: which kernels, containers and AppArmor profiles let an
//! unpackaged Chromium build its sandbox is not something to guess.

use crate::sync::Mutex;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// Set to `1` to start every browser without its sandbox.
pub const ENV: &str = "WEBPROBE_BROWSER_NO_SANDBOX";

/// Why a browser is started without its sandbox.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Off {
    /// WebProbe runs as root.
    Root,
    /// [`ENV`] is set.
    Asked,
    /// The browser did not start with the sandbox on.
    DoesNotStart,
}

impl Off {
    /// For the log.
    pub fn why(self) -> &'static str {
        match self {
            Off::Root => {
                "WebProbe runs as root, and Chromium does not start as root with its sandbox on"
            }
            Off::Asked => {
                "the setting allows it (Embedded browser settings, or WEBPROBE_BROWSER_NO_SANDBOX is set)"
            }
            Off::DoesNotStart => {
                "this browser does not start with its sandbox on this system (user namespaces are unavailable or restricted)"
            }
        }
    }
}

/// True when WebProbe runs as root.
pub fn running_as_root() -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata("/proc/self")
            .map(|m| m.uid() == 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// The project's "Allow the browser to run without a sandbox" setting, set
/// by whoever loads the project: it feeds the same decision as [`ENV`].
static ALLOWED_OFF: AtomicBool = AtomicBool::new(false);

/// Turn the setting's half of the wish on or off. The variable keeps working
/// either way.
pub fn set_allowed_off(on: bool) {
    ALLOWED_OFF.store(on, Ordering::SeqCst);
}

fn asked() -> bool {
    ALLOWED_OFF.load(Ordering::SeqCst) || std::env::var_os(ENV).is_some_and(|v| v == "1")
}

/// The rule: root and the user's wish need no trial; otherwise the sandbox
/// stays on when the browser starts with it.
pub fn decide(root: bool, asked: bool, starts: impl FnOnce() -> bool) -> Option<Off> {
    if root {
        Some(Off::Root)
    } else if asked {
        Some(Off::Asked)
    } else if starts() {
        None
    } else {
        Some(Off::DoesNotStart)
    }
}

/// Root or the user's wish, without a trial: for a browser window the user
/// watches, where a failed start is seen at once.
pub fn off_without_trial() -> Option<Off> {
    decide(running_as_root(), asked(), || true)
}

/// How long the trial may take before the browser is taken for stuck.
const TRIAL: Duration = Duration::from_secs(20);

/// Whether `bin` starts headless with its sandbox on: it is asked to print
/// an empty page and exit.
fn starts_sandboxed(bin: &Path) -> bool {
    let profile = std::env::temp_dir().join(format!(
        "webprobe-sandbox-trial-{}",
        crate::util::rnd_id(16)
    ));
    if crate::util::private_dir(&profile).is_err() {
        return false;
    }
    let mut cmd = std::process::Command::new(bin);
    cmd.args([
        "--headless=new",
        "--disable-gpu",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-background-networking",
        &format!("--user-data-dir={}", profile.display()),
        "--dump-dom",
        "about:blank",
    ])
    .stdin(std::process::Stdio::null())
    .stdout(std::process::Stdio::null())
    .stderr(std::process::Stdio::null());
    crate::util::own_process_group(&mut cmd);
    let started = match cmd.spawn() {
        Ok(mut child) => {
            let pid = child.id();
            let (tx, rx) = std::sync::mpsc::channel();
            let waiter = crate::util::try_spawn_named("sandbox-trial", move || {
                let _ = tx.send(child.wait().map(|s| s.success()).unwrap_or(false));
            });
            match waiter {
                Ok(_) => match rx.recv_timeout(TRIAL) {
                    Ok(ok) => ok,
                    Err(_) => {
                        crate::util::kill_process_tree(
                            pid,
                            Some(&profile.display().to_string()),
                            Duration::from_secs(1),
                        );
                        false
                    }
                },
                Err(_) => false,
            }
        }
        Err(_) => false,
    };
    let _ = std::fs::remove_dir_all(&profile);
    started
}

fn decided() -> &'static Mutex<HashMap<PathBuf, Option<Off>>> {
    static DECIDED: OnceLock<Mutex<HashMap<PathBuf, Option<Off>>>> = OnceLock::new();
    DECIDED.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Why `bin` is started without its sandbox, or None when it keeps it.
/// Tried once per binary in a process; the reason is logged once.
pub fn off_for(bin: &Path) -> Option<Off> {
    // Root and the wish need no trial and are never remembered: the setting
    // can change while WebProbe runs.
    if let Some(off) = off_without_trial() {
        return Some(off);
    }
    if let Some(known) = decided().lock().get(bin) {
        return *known;
    }
    // Outside the lock: the trial takes about a second.
    let off = decide(running_as_root(), asked(), || starts_sandboxed(bin));
    if decided().lock().insert(bin.to_path_buf(), off).is_none()
        && let Some(off) = off
    {
        tracing::warn!(
            target: "webprobe",
            event_code = "browser.sandbox.off",
            browser = %bin.display(),
            "The browser runs without its sandbox: {}",
            off.why()
        );
    }
    off
}

/// The arguments that decision adds to the browser's command line.
pub fn args_for(bin: &Path) -> &'static [&'static str] {
    args_of(off_for(bin))
}

/// The arguments for a decision already taken.
pub fn args_of(off: Option<Off>) -> &'static [&'static str] {
    match off {
        Some(_) => &["--no-sandbox"],
        None => &[],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sandbox_stays_on_unless_it_cannot_work() {
        assert_eq!(decide(false, false, || true), None);
        assert_eq!(decide(false, false, || false), Some(Off::DoesNotStart));
        assert_eq!(decide(false, true, || true), Some(Off::Asked));
        assert_eq!(decide(true, false, || true), Some(Off::Root));
        assert!(args_of(None).is_empty());
        assert_eq!(args_of(Some(Off::Root)), ["--no-sandbox"]);
    }

    #[test]
    fn root_and_the_users_wish_need_no_trial() {
        let tried = std::cell::Cell::new(false);
        let trial = || {
            tried.set(true);
            true
        };
        assert_eq!(decide(true, false, trial), Some(Off::Root));
        assert!(!tried.get());
        let trial = || {
            tried.set(true);
            true
        };
        assert_eq!(decide(false, true, trial), Some(Off::Asked));
        assert!(!tried.get());
    }

    /// The setting is the variable's equal: it takes the sandbox off with no
    /// trial, and off again it leaves the decision as it was.
    #[test]
    fn the_setting_feeds_the_same_decision_as_the_variable() {
        set_allowed_off(true);
        let expected = if running_as_root() {
            Off::Root
        } else {
            Off::Asked
        };
        assert_eq!(off_without_trial(), Some(expected));
        assert_eq!(off_for(Path::new("/nonexistent/browser")), Some(expected));
        set_allowed_off(false);
        if !running_as_root() && std::env::var_os(ENV).is_none() {
            assert_eq!(off_without_trial(), None);
        }
    }

    /// The trial reads the browser's exit: a stand-in that exits 0 starts,
    /// one that exits 1 (Chromium's "No usable sandbox!") does not, and a
    /// missing binary does not.
    #[cfg(unix)]
    #[test]
    fn the_trial_follows_the_browsers_exit() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "webprobe-sandbox-trial-test-{}-{:x}",
            std::process::id(),
            crate::util::now_millis()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let script = |name: &str, body: &str| {
            let p = dir.join(name);
            std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            p
        };
        assert!(starts_sandboxed(&script("ok", "exit 0")));
        assert!(!starts_sandboxed(&script("fatal", "exit 1")));
        assert!(!starts_sandboxed(&dir.join("absent")));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
