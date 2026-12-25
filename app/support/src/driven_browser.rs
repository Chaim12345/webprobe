//! The headless browsers WebProbe drives itself (the browser crawl and the
//! DOM probe): each has a process tree and a profile folder of its own, and
//! neither may outlive the run (#1829). The profile can hold the session a
//! signed-in crawl was given.
//!
//! Three things end them: dropping the [`DrivenBrowser`], [`end_all`] when
//! the program closes in the middle of a crawl, and, when the program was
//! killed, the kernel (Linux) and [`remove_leftovers`] at the next start of
//! a browser.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use crate::sync::Mutex;
use crate::util;

/// Browsers running now: the main process and the profile folder.
static RUNNING: Mutex<Vec<(u32, PathBuf)>> = Mutex::new(Vec::new());

/// The first part of a profile folder's name, before the process id.
const KINDS: [&str; 2] = ["webprobe-crawl-", "webprobe-dom-"];

/// The profile folder of a browser on DevTools port `port`.
pub fn profile(kind: Kind, port: u16) -> PathBuf {
    std::env::temp_dir().join(format!(
        "{}{}-{port}",
        KINDS[kind as usize],
        std::process::id()
    ))
}

/// What the browser is for.
#[derive(Debug, Clone, Copy)]
pub enum Kind {
    Crawl = 0,
    DomProbe = 1,
}

/// A running browser; dropping it ends the process tree and removes the
/// profile folder.
pub struct DrivenBrowser {
    child: Child,
    profile: PathBuf,
}

impl DrivenBrowser {
    /// Start `cmd` with its output discarded. `profile` is the folder its
    /// arguments name, from [`profile`]; it is made here, for this user only.
    /// The browser belongs to the calling thread: on Linux it ends when that
    /// thread does.
    pub fn start(mut cmd: Command, profile: PathBuf) -> std::io::Result<DrivenBrowser> {
        remove_leftovers();
        util::own_process_group(&mut cmd);
        util::end_with_parent(&mut cmd);
        cmd.stdout(Stdio::null()).stderr(Stdio::null());
        // Held over the start, so `end_all` cannot miss a browser that is
        // running but not listed yet.
        let mut running = RUNNING.lock();
        util::private_dir(&profile)?;
        let child = cmd.spawn().inspect_err(|_| {
            let _ = std::fs::remove_dir_all(&profile);
        })?;
        running.push((child.id(), profile.clone()));
        Ok(DrivenBrowser { child, profile })
    }

    /// Whether the browser's main process has not ended.
    pub fn is_running(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    /// The main process.
    pub fn id(&self) -> u32 {
        self.child.id()
    }
}

impl Drop for DrivenBrowser {
    fn drop(&mut self) {
        // The whole browser tree, not just its main process (see
        // kill_process_tree).
        let marker = self.profile.display().to_string();
        util::end_child(&mut self.child, Some(&marker), Duration::from_secs(2));
        let _ = std::fs::remove_dir_all(&self.profile);
        RUNNING.lock().retain(|(pid, _)| *pid != self.child.id());
    }
}

fn end(pid: u32, profile: &Path) {
    util::kill_process_tree(
        pid,
        Some(&profile.display().to_string()),
        Duration::from_secs(2),
    );
}

/// End every browser still running and remove its folder: the program is
/// closing and does not wait for the crawl that drives it.
pub fn end_all() {
    let running: Vec<(u32, PathBuf)> = RUNNING.lock().clone();
    for (pid, profile) in running {
        end(pid, &profile);
        let _ = std::fs::remove_dir_all(&profile);
    }
}

/// Remove what browsers of a WebProbe that was killed left behind.
fn remove_leftovers() {
    let Ok(entries) = std::fs::read_dir(std::env::temp_dir()) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(owner) = name.to_str().and_then(owner) else {
            continue;
        };
        let path = entry.path();
        // In a container the next run often has the same process id.
        let left = if owner == std::process::id() {
            !RUNNING.lock().iter().any(|(_, p)| *p == path)
        } else {
            !util::process_exists(owner)
        };
        if left {
            util::kill_marked(&path.display().to_string());
            let _ = std::fs::remove_dir_all(&path);
        }
    }
}

/// The process that made the profile folder `name`; None for any other name.
fn owner(name: &str) -> Option<u32> {
    let rest = KINDS.iter().find_map(|kind| name.strip_prefix(kind))?;
    let (pid, port) = rest.split_once('-')?;
    port.parse::<u16>().ok()?;
    pid.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_profile_folders_have_an_owner() {
        assert_eq!(owner("webprobe-crawl-812-40123"), Some(812));
        assert_eq!(owner("webprobe-dom-9-1"), Some(9));
        for other in [
            "webprobe-crawl-812",
            "webprobe-crawl-812-notes",
            "webprobe-crawl-x-40123",
            "webprobe-browser-8080",
            "chrome-812-40123",
        ] {
            assert_eq!(owner(other), None, "{other}");
        }
    }

    /// Stands in for a browser: a shell with a child of its own, both named
    /// after the profile.
    #[cfg(target_os = "linux")]
    fn stand_in(profile: &Path) -> Command {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "sleep 300 & wait", &profile.display().to_string()]);
        cmd
    }

    #[cfg(target_os = "linux")]
    fn wait_until(what: &str, done: impl Fn() -> bool) {
        let t0 = std::time::Instant::now();
        while !done() {
            assert!(t0.elapsed() < Duration::from_secs(10), "{what}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Running, and not a zombie waiting to be reaped.
    #[cfg(target_os = "linux")]
    fn runs(pid: u32) -> bool {
        std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|s| !s.contains(") Z "))
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_dropped_browser_leaves_no_process_and_no_folder() {
        let folder = profile(Kind::Crawl, 1);
        let browser = DrivenBrowser::start(stand_in(&folder), folder.clone()).unwrap();
        let pid = browser.child.id();
        // Another browser starting leaves this one alone.
        remove_leftovers();
        assert!(runs(pid) && folder.exists());
        drop(browser);
        assert!(!runs(pid) && !folder.exists());
    }

    /// #1829: nobody is left to drop the browser when WebProbe is killed.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_browser_ends_when_the_thread_that_drives_it_is_gone() {
        let folder = profile(Kind::Crawl, 2);
        let pid = std::thread::spawn({
            let folder = folder.clone();
            move || {
                let browser = DrivenBrowser::start(stand_in(&folder), folder).unwrap();
                let pid = browser.child.id();
                std::mem::forget(browser);
                pid
            }
        })
        .join()
        .unwrap();
        wait_until("the browser outlived its driver", || !runs(pid));
        RUNNING.lock().retain(|(p, _)| *p != pid);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn folders_of_a_killed_run_are_removed_and_those_of_a_live_one_kept() {
        let mut gone = Command::new("true").spawn().unwrap();
        gone.wait().unwrap();
        let temp = std::env::temp_dir();
        let left = temp.join(format!("webprobe-crawl-{}-3", gone.id()));
        // Process 1 always runs.
        let other = temp.join("webprobe-dom-1-3");
        for d in [&left, &other] {
            std::fs::create_dir_all(d.join("Default")).unwrap();
        }
        remove_leftovers();
        assert!(!left.exists());
        assert!(other.exists());
        std::fs::remove_dir_all(&other).unwrap();
    }
}
