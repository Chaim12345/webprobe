//! Launching the embedded browser: finding Burp's bundled Chromium or Chrome, a private profile with the proxy CA, and its command line.

pub mod dom_invader;

use webprobe_core::tool_settings::BrowserUserOptions;

/// Where Burp's own embedded Chromium lives, if the Burp installation is
/// present on this machine. build 52685 ships a versioned Chromium directory
/// next to burpsuite.jar (/opt/BurpSuite/burpbrowser/<version>/chrome); the
/// reference install has 150.0.7871.186. Returned newest-first when several
/// versions are installed.
fn burp_bundled_browsers() -> Vec<std::path::PathBuf> {
    let mut out: Vec<(u64, std::path::PathBuf)> = Vec::new();
    for root in webprobe_core::paths::burp_browser_roots() {
        let Ok(entries) = std::fs::read_dir(&root) else {
            continue;
        };
        for e in entries.flatten() {
            let p = e.path();
            let chrome = p.join(format!("chrome{}", std::env::consts::EXE_SUFFIX));
            if !chrome.is_file() {
                continue;
            }
            // Version directories sort numerically; a non-numeric name sorts 0.
            let ver: u64 = e
                .file_name()
                .to_string_lossy()
                .split('.')
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            out.push((ver, chrome));
        }
    }
    out.sort_by_key(|x| std::cmp::Reverse(x.0));
    out.into_iter().map(|(_, p)| p).collect()
}

/// A launcher script that pins its own `--user-data-dir` (e.g. an xrdp
/// wrapper in /usr/local/bin) hands every launch to the desktop browser that
/// is already open, dropping our proxy flags. Distro launchers (/usr/bin/
/// chromium, google-chrome) are scripts too but pass the profile through.
fn pins_profile(path: &std::path::Path) -> bool {
    let Ok(bytes) = std::fs::read(path) else {
        return false;
    };
    bytes.starts_with(b"#!")
        && bytes.len() < 64 * 1024
        && String::from_utf8_lossy(&bytes).contains("--user-data-dir")
}

/// The browser candidates as absolute paths, in preference order: Burp's own
/// bundled Chromium first (the real embedded browser of build 52685), then the
/// system Chrome/Chromium found on PATH (build 52685 also drives
/// chrome/chromium by name: Zrg5.java:38 / Zrgu.java:28), skipping
/// profile-pinning wrappers.
fn browser_candidates() -> Vec<String> {
    let mut v: Vec<String> = burp_bundled_browsers()
        .into_iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    let path = std::env::var_os("PATH").unwrap_or_default();
    for name in [
        "google-chrome-stable",
        "google-chrome",
        "chromium-browser",
        "chromium",
    ] {
        for dir in std::env::split_paths(&path) {
            let p = dir.join(name);
            if p.is_file() && !pins_profile(&p) {
                let canon = |x: &str| std::fs::canonicalize(x).unwrap_or_else(|_| x.into());
                let s = p.to_string_lossy().into_owned();
                if !v.iter().any(|x| canon(x) == canon(&s)) {
                    v.push(s);
                }
            }
        }
    }
    for p in ["/opt/google/chrome/chrome", "/usr/lib/chromium/chromium"] {
        if std::path::Path::new(p).is_file() && !v.iter().any(|x| x == p) {
            v.push(p.into());
        }
    }
    v.extend(
        (webprobe_core::paths::installed_browsers().into_iter())
            .map(|p| p.to_string_lossy().into_owned()),
    );
    v
}

/// The profile for the browser of the listener on `port` (the private browser
/// listener, random per WebProbe run, as Burp uses a fresh profile per
/// browser session). A second launch in the same run opens a window in the
/// running instance; another WebProbe gets its own instance instead of
/// borrowing one wired to the wrong proxy.
fn browser_profile(port: u16) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("webprobe-browser-{port}"))
}

webprobe_core::net::tool_slot!(
    /// Browsers opened from WebProbe (main pid, profile dir), closed on exit
    /// (was `Shared::browsers`, F-15 #1309).
    LaunchedBrowsers(webprobe_core::sync::Mutex<Vec<(u32, String)>>)
);

/// Close the browsers WebProbe opened (whole process trees). Burp's browser
/// closes when Burp exits; leaving them would keep tens of processes running.
/// The one a crawl or the DOM probe drives right now goes with them (#1829).
pub fn close_launched_browsers(shared: &webprobe_core::net::Shared) {
    let launched: LaunchedBrowsers = shared.tool_state.get_or_insert();
    let drained: Vec<(u32, String)> = launched.lock().drain(..).collect();
    for (pid, profile) in drained {
        webprobe_core::util::kill_process_tree(
            pid,
            Some(&profile),
            std::time::Duration::from_secs(2),
        );
    }
    webprobe_core::driven_browser::end_all();
}

/// A private HOME for the browser whose NSS database (~/.pki/nssdb, where
/// Chromium on Linux reads user-added roots) trusts WebProbe's CA, so HTTPS
/// through the proxy loads with no warning, the way Burp's browser trusts
/// Burp's CA. Only this browser sees it: the user's own browsers and the
/// system trust store are untouched. None when certutil (libnss3-tools) is
/// missing; --ignore-certificate-errors still lets pages load then.
fn browser_home_with_ca(profile: &std::path::Path, ca_pem: &str) -> Option<std::path::PathBuf> {
    let home = profile.join("home");
    let db = home.join(".pki").join("nssdb");
    let marker = db.join("webprobe-ca.pem");
    if std::fs::read_to_string(&marker).ok().as_deref() == Some(ca_pem) {
        return Some(home);
    }
    std::fs::create_dir_all(&db).ok()?;
    let dbarg = format!("sql:{}", db.display());
    let certutil = |args: &[&str]| {
        webprobe_core::program::command("certutil")
            .args(args)
            .output()
            .ok()
            .filter(|o| o.status.success())
    };
    if !db.join("cert9.db").exists() {
        certutil(&["-N", "-d", &dbarg, "--empty-password"])?;
    }
    std::fs::write(&marker, ca_pem).ok()?;
    let _ = certutil(&["-D", "-d", &dbarg, "-n", "WebProbe Local CA"]);
    certutil(&[
        "-A",
        "-d",
        &dbarg,
        "-n",
        "WebProbe Local CA",
        "-t",
        "C,,",
        "-i",
        &marker.to_string_lossy(),
    ])?;
    Some(home)
}

/// First-run preferences that keep the browser's own traffic out of the
/// proxy and the history: no omnibox search suggestions (every keystroke in
/// the address bar would go to the search engine), no sign-in, no Safe
/// Browsing lookups, no network prediction, no alternate error pages.
fn seed_browser_prefs(profile: &std::path::Path) {
    let file = profile.join("Default").join("Preferences");
    if file.exists() {
        return;
    }
    let prefs = serde_json::json!({
        "search": {"suggest_enabled": false},
        "signin": {"allowed": false},
        "safebrowsing": {"enabled": false},
        "net": {"network_prediction_options": 2},
        "alternate_error_pages": {"enabled": false},
        "browser": {"has_seen_welcome_page": true},
        "url_keyed_anonymized_data_collection": {"enabled": false},
        "translate": {"enabled": false},
    });
    if std::fs::create_dir_all(file.parent().unwrap()).is_ok() {
        let _ = std::fs::write(&file, prefs.to_string());
    }
}

/// Delete browser profiles left by earlier WebProbe runs whose browser is no
/// longer running (each run gets a new random listener port, so they pile up).
fn clear_old_profiles(current: u16) {
    let Ok(entries) = std::fs::read_dir(std::env::temp_dir()) else {
        return;
    };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let Some(port) = name
            .strip_prefix("webprobe-browser-")
            .and_then(|p| p.parse::<u16>().ok())
        else {
            continue;
        };
        if port == current || !e.path().is_dir() {
            continue;
        }
        clear_stale_lock(&e.path());
        if std::fs::symlink_metadata(e.path().join("SingletonLock")).is_err() {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
}

/// What the browser prints, in the profile it runs with.
const BROWSER_LOG: &str = "webprobe-browser.log";

/// What Chromium keeps in a data folder: the profiles (cookies, history, site
/// data, cache) and what goes with them.
fn is_browser_data(name: &str) -> bool {
    const NAMES: [&str; 16] = [
        "Default",
        "Guest Profile",
        "System Profile",
        "Local State",
        "Last Version",
        "Last Browser",
        "First Run",
        "Variations",
        "BrowserMetrics",
        "BrowserMetrics-spare.pma",
        "Crashpad",
        "Safe Browsing",
        "ShaderCache",
        "GrShaderCache",
        "GraphiteDawnCache",
        "segmentation_platform",
    ];
    NAMES.contains(&name)
        || (name.strip_prefix("Profile "))
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Delete what the browser stored in `folder`: cookies, history, site data and
/// cache. Whether there was any. The user names the folder, so only what
/// Chromium itself puts there goes, only where WebProbe's browser has run, and
/// not while a browser has it open.
pub fn clear_stored_data(folder: &std::path::Path) -> std::io::Result<bool> {
    if !folder.join(BROWSER_LOG).is_file() {
        return Ok(false);
    }
    clear_stale_lock(folder);
    if std::fs::symlink_metadata(folder.join("SingletonLock")).is_ok() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::ResourceBusy,
            "a browser is using it; close it first",
        ));
    }
    let mut any = false;
    for entry in std::fs::read_dir(folder)? {
        let entry = entry?;
        if !is_browser_data(&entry.file_name().to_string_lossy()) {
            continue;
        }
        // The type of the entry itself: a link is removed, not followed.
        if entry.file_type()?.is_dir() {
            std::fs::remove_dir_all(entry.path())?;
        } else {
            webprobe_core::files::remove(&entry.path())?;
        }
        any = true;
    }
    // Kept, as the sign that the folder is ours, without what it names.
    std::fs::File::create(folder.join(BROWSER_LOG))?;
    Ok(any)
}

/// Remove Chromium's singleton lock when the process that holds it is gone
/// (a crashed or killed browser leaves it behind and blocks the next start).
/// The lock is a symlink to "<host>-<pid>".
fn clear_stale_lock(profile: &std::path::Path) {
    let lock = profile.join("SingletonLock");
    let Ok(target) = std::fs::read_link(&lock) else {
        return;
    };
    let t = target.to_string_lossy();
    let Some((host, pid)) = t.rsplit_once('-') else {
        return;
    };
    let this_host = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    let alive = pid
        .parse::<u32>()
        .is_ok_and(|p| std::path::Path::new(&format!("/proc/{p}")).exists());
    if host == this_host.trim() && !alive {
        for f in ["SingletonLock", "SingletonSocket", "SingletonCookie"] {
            let _ = webprobe_core::files::remove(&profile.join(f));
        }
    }
}

/// The profile to start with: the user's browser data folder when "Store
/// browser data" is on, unless a browser WebProbe did not start holds it
/// (another WebProbe's: opening there would use that one's proxy), else the
/// temporary one of this run.
fn chosen_profile(
    options: &BrowserUserOptions,
    port: u16,
    ours: &[String],
) -> (std::path::PathBuf, Option<String>) {
    if !options.store_data || options.data_folder.is_empty() {
        return (browser_profile(port), None);
    }
    let folder = std::path::PathBuf::from(&options.data_folder);
    clear_stale_lock(&folder);
    let held = std::fs::symlink_metadata(folder.join("SingletonLock")).is_ok();
    if held && !ours.iter().any(|p| std::path::Path::new(p) == folder) {
        let why = format!(
            "The browser data folder {} is in use by another browser: this one starts with a temporary profile",
            folder.display()
        );
        return (browser_profile(port), Some(why));
    }
    (folder, None)
}

/// Put the Embedded browser settings on the command line: the profile, "Use
/// the GPU" off, "Log browser communication" as Chromium's network log, and
/// the DevTools pipe when DOM Invader is on.
fn apply_settings_args(
    args: &mut Vec<String>,
    profile: &std::path::Path,
    disable_gpu: bool,
    net_log: Option<&std::path::Path>,
    dom_invader: bool,
) {
    for arg in args.iter_mut() {
        if arg.starts_with("--user-data-dir=") {
            *arg = format!("--user-data-dir={}", profile.display());
        }
    }
    // Before the first tab's URL, which stays last.
    let at = args.len().saturating_sub(1);
    if disable_gpu {
        args.insert(at, "--disable-gpu".into());
    }
    if let Some(file) = net_log {
        args.insert(at, format!("--log-net-log={}", file.display()));
    }
    if dom_invader {
        args.insert(at, dom_invader::PIPE_FLAG.into());
        args.insert(at, dom_invader::NOT_A_ROBOT_FLAG.into());
    }
}

/// The launch arguments: proxy preconfigured, the per-port profile, Burp's own
/// embedded-browser flags (burp.Zi9a.java:57 passes `--class=burp-browser`
/// and `--ignore-certificate-errors`, so HTTPS through the proxy's MITM CA
/// works without installing the CA), `--no-sandbox` when running as root,
/// and `start` as the first tab.
fn browser_args(port: u16, root: bool, start: &str) -> Vec<String> {
    let mut v = vec![
        format!("--proxy-server=http://127.0.0.1:{port}"),
        // Chromium sends localhost / 127.0.0.1 direct unless told otherwise;
        // Burp's browser passes this so local targets go through the proxy.
        "--proxy-bypass-list=<-loopback>".into(),
        format!("--user-data-dir={}", browser_profile(port).display()),
        "--class=burp-browser".into(),
        "--ignore-certificate-errors".into(),
        "--no-first-run".into(),
        "--no-default-browser-check".into(),
        // Burp's browser flags that keep the browser's own background traffic
        // (Safe Browsing, component updates, pings) out of the proxy.
        "--disable-background-networking".into(),
        "--no-pings".into(),
        "--disable-default-apps".into(),
        "--disable-breakpad".into(),
        "--disable-crash-reporter".into(),
        "--no-service-autorun".into(),
        "--disable-features=ChromeWhatsNewUI,HttpsUpgrades,LensOverlay,TrackingProtection3pcd"
            .into(),
    ];
    if root {
        v.push("--no-sandbox".into());
    }
    // A normal browser window, with its tab strip and address bar, as Burp's
    // embedded browser has. (An earlier --app window had neither, so there
    // was nowhere to type a URL.)
    v.push(start.to_string());
    v
}

/// "Open browser" (build 52685 Zw5t.java:63, Zrxt.java:217): launch a
/// proxy-configured Chromium. Burp embeds its own Chromium; when the Burp
/// installation is present WebProbe launches that exact binary, so the
/// browsing surface is Burp's own — otherwise the system Chrome/Chromium.
/// The launch is checked: a browser that exits with an error within 1.5
/// seconds is reported (with its last log line) and the next candidate is
/// tried; a quick clean exit means the window opened in this proxy's running
/// instance.
pub fn launch_preconfigured_browser(
    shared: &std::sync::Arc<webprobe_core::net::Shared>,
) -> Result<String, String> {
    let port = webprobe_core::net::browser_listener(shared)?;
    clear_old_profiles(port);
    // A blank first tab, ready for a URL. Not Chromium's new tab page, which
    // fetches its own content from the network through the proxy and into
    // the history. WebProbe's own page stays at http://webprobe/.
    let start = "about:blank";
    // Root, or the user's wish (WEBPROBE_BROWSER_NO_SANDBOX=1; Burp's
    // "Allow Burp's browser to run without a sandbox"). No trial start for a
    // window the user watches.
    // The setting reaches that decision through `tool_settings::set`.
    let no_sandbox = webprobe_core::browser_sandbox::off_without_trial().is_some();
    let settings = webprobe_core::tool_settings::get(shared);
    let user = webprobe_core::tool_settings::browser_user(shared);
    let ours: Vec<String> = shared
        .tool_state
        .get_or_insert::<LaunchedBrowsers>()
        .lock()
        .iter()
        .map(|(_, profile)| profile.clone())
        .collect();
    let (profile, why) = chosen_profile(&user, port, &ours);
    if let Some(why) = why {
        shared.log(&why);
    }
    let net_log = (user.log_communication && !user.log_folder.is_empty()).then(|| {
        std::path::PathBuf::from(&user.log_folder).join(format!(
            "browser-net-{}.json",
            webprobe_core::util::now_millis()
        ))
    });
    if let Some(dir) = net_log.as_ref().and_then(|f| f.parent())
        && let Err(e) = std::fs::create_dir_all(dir)
    {
        shared.log(&format!(
            "Browser log folder {} could not be made: {e}",
            dir.display()
        ));
    }
    // Off, the browser starts as it always did: no pipe, no thread.
    let invader = dom_invader::SUPPORTED && dom_invader::settings(shared).on;
    let mut args = browser_args(port, no_sandbox, start);
    apply_settings_args(
        &mut args,
        &profile,
        settings.browser_disable_gpu,
        net_log.as_deref(),
        invader,
    );
    // The profile holds the session cookies of the sites that are tested.
    if profile == browser_profile(port) {
        webprobe_core::util::private_dir(&profile)
            .map_err(|e| format!("the browser's profile folder: {e}"))?;
    } else {
        let _ = std::fs::create_dir_all(&profile);
    }
    clear_stale_lock(&profile);
    let log_path = profile.join(BROWSER_LOG);
    seed_browser_prefs(&profile);
    let home = browser_home_with_ca(&profile, shared.mitm.ca_pem());
    if home.is_none() {
        shared.log("certutil not found: the browser will load HTTPS through the proxy but mark it Not secure (install libnss3-tools)");
    }
    let mut tried = Vec::new();
    for name in browser_candidates() {
        let log = std::fs::File::create(&log_path).ok();
        let mut cmd = webprobe_core::program::command(&name);
        webprobe_core::child_env::restore(&mut cmd);
        webprobe_core::util::own_process_group(&mut cmd);
        cmd.args(&args).stdout(std::process::Stdio::null());
        #[cfg(unix)]
        let pipe = match invader.then(|| webprobe_core::util::debug_pipe(&mut cmd)) {
            Some(Err(e)) => {
                tried.push(format!("{name}: no pipe for DOM Invader ({e})"));
                continue;
            }
            Some(Ok(pipe)) => Some(pipe),
            None => None,
        };
        if let Some(h) = &home {
            // The X server cookie is found through HOME by default; keep it.
            if std::env::var_os("XAUTHORITY").is_none()
                && let Some(real) = std::env::var_os("HOME")
            {
                let xa = std::path::PathBuf::from(real).join(".Xauthority");
                if xa.exists() {
                    cmd.env("XAUTHORITY", xa);
                }
            }
            cmd.env("HOME", h);
        }
        match log {
            Some(f) => cmd.stderr(f),
            None => cmd.stderr(std::process::Stdio::null()),
        };
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                tried.push(format!("{name}: spawn failed ({e})"));
                continue;
            }
        };
        let t0 = std::time::Instant::now();
        let mut exit = None;
        while t0.elapsed() < std::time::Duration::from_millis(1500) {
            if let Ok(Some(st)) = child.try_wait() {
                exit = Some(st);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        let is_burp = name.contains("burpbrowser");
        match exit {
            Some(st) if !st.success() => {
                let last = std::fs::read_to_string(&log_path)
                    .unwrap_or_default()
                    .lines()
                    .rev()
                    .find(|l| !l.trim().is_empty())
                    .map(|l| l.trim().chars().take(200).collect::<String>())
                    .unwrap_or_else(|| format!("exit {st}"));
                tried.push(format!("{name}: exited ({last})"));
                continue;
            }
            Some(_) => {
                shared.log(&format!(
                    "Opened a new window in the browser already running for proxy 127.0.0.1:{port}"
                ));
                if invader && dom_invader::status(shared).connected == 0 {
                    shared.log("DOM Invader: the browser that is open was started without it. Close that browser and open it again.");
                }
            }
            None => {
                // Closed with WebProbe, like Burp's browser (App::on_exit).
                let launched: LaunchedBrowsers = shared.tool_state.get_or_insert();
                launched
                    .lock()
                    .push((child.id(), profile.display().to_string()));
                // Reap it when it closes, so no zombie is left behind.
                webprobe_core::util::spawn_contained("tools", move || {
                    let _ = child.wait();
                });
                #[cfg(unix)]
                if let Some(pipe) = pipe {
                    // The browser's ends of the pipe are closed here, so
                    // that the reader sees the browser close its own.
                    drop(cmd);
                    dom_invader::drive(shared, pipe);
                }
                shared.log(&format!(
                    "Launched {name} with the proxy preconfigured (127.0.0.1:{port}){}",
                    if is_burp {
                        " — Burp's own bundled Chromium"
                    } else {
                        ""
                    }
                ));
            }
        }
        return Ok(if is_burp {
            format!("{name} (Burp embedded Chromium)")
        } else {
            name
        });
    }
    Err(if tried.is_empty() {
        "no Chromium found. Install Burp (which ships its own embedded Chromium) or Google Chrome."
            .into()
    } else {
        format!("the browser did not start: {}", tried.join("; "))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// "Clear all" takes what Chromium stored and nothing else, and leaves a
    /// folder alone in which no browser of WebProbe's has run.
    #[test]
    fn clearing_browser_data_leaves_other_files_alone() {
        let dir = std::env::temp_dir().join(format!("wp-browser-clear-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cookies = dir.join("Default").join("Cookies");
        let (state, own) = (dir.join("Local State"), dir.join("Profile notes.txt"));
        let fill = || {
            std::fs::create_dir_all(cookies.parent().unwrap()).unwrap();
            for file in [&cookies, &state, &own] {
                std::fs::write(file, "x").unwrap();
            }
        };
        fill();
        assert!(!clear_stored_data(&dir).unwrap());
        assert!(cookies.exists(), "not a folder WebProbe's browser used");
        std::fs::write(dir.join(BROWSER_LOG), "x").unwrap();
        assert!(clear_stored_data(&dir).unwrap());
        assert!(!cookies.exists() && !state.exists() && own.exists());
        assert!(!clear_stored_data(&dir).unwrap(), "nothing is left");
        #[cfg(target_os = "linux")]
        {
            fill();
            let host = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
            let held = format!("{}-{}", host.trim(), std::process::id());
            std::os::unix::fs::symlink(held, dir.join("SingletonLock")).unwrap();
            assert!(clear_stored_data(&dir).is_err() && cookies.exists());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The Embedded browser settings reach the command line, and a data
    /// folder another browser holds is not used.
    #[test]
    #[cfg(target_os = "linux")]
    fn the_browser_settings_change_the_command_line() {
        let dir = std::env::temp_dir().join(format!("wp-browser-data-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let off = BrowserUserOptions::default();
        assert_eq!(chosen_profile(&off, 4001, &[]).0, browser_profile(4001));
        let on = BrowserUserOptions {
            store_data: true,
            data_folder: dir.display().to_string(),
            ..Default::default()
        };
        assert_eq!(chosen_profile(&on, 4001, &[]).0, dir);
        let mut args = browser_args(4001, false, "about:blank");
        apply_settings_args(&mut args, &dir, true, Some(&dir.join("net.json")), false);
        assert!(args.contains(&format!("--user-data-dir={}", dir.display())));
        assert!(args.contains(&"--disable-gpu".to_string()));
        assert!(args.iter().any(|a| a.starts_with("--log-net-log=")));
        assert_eq!(args.last().map(String::as_str), Some("about:blank"));
        let mut plain = browser_args(4001, false, "about:blank");
        apply_settings_args(&mut plain, &browser_profile(4001), false, None, false);
        assert_eq!(plain, browser_args(4001, false, "about:blank"));
        // DOM Invader: a pipe and never a port, and only when it is on.
        assert!(!plain.iter().any(|a| a.contains("remote-debugging")));
        apply_settings_args(&mut plain, &browser_profile(4001), false, None, true);
        assert!(plain.contains(&"--remote-debugging-pipe".to_string()));
        assert!(plain.contains(&"--disable-blink-features=AutomationControlled".to_string()));
        assert!(!plain.iter().any(|a| a.contains("remote-debugging-port")));
        assert_eq!(plain.last().map(String::as_str), Some("about:blank"));
        // Held by a live process that is not one of ours.
        let host = std::fs::read_to_string("/proc/sys/kernel/hostname")
            .unwrap_or_default()
            .trim()
            .to_string();
        std::os::unix::fs::symlink(
            format!("{host}-{}", std::process::id()),
            dir.join("SingletonLock"),
        )
        .unwrap();
        let (profile, why) = chosen_profile(&on, 4001, &[]);
        assert_eq!(profile, browser_profile(4001));
        assert!(why.is_some());
        let ours = [dir.display().to_string()];
        assert_eq!(chosen_profile(&on, 4001, &ours).0, dir);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn browser_launch_configuration_is_grounded() {
        // Burp's own bundled Chromium leads the preference order when the Burp
        // installation is present (that is the real embedded browser); the
        // system names follow (Zrg5.java:38 / Zrgu.java:28 mention "chrome",
        // "chromium").
        let cands = browser_candidates();
        let burp: Vec<&String> = cands.iter().filter(|c| c.contains("burpbrowser")).collect();
        if !burp.is_empty() {
            // Newest bundled version first, and always ahead of the system ones.
            if let Some(sys) = cands.iter().position(|c| !c.contains("burpbrowser")) {
                assert!(
                    cands
                        .iter()
                        .position(|c| c.contains("burpbrowser"))
                        .unwrap()
                        < sys
                );
            }
            let v: Vec<u64> = burp
                .iter()
                .map(|p| {
                    std::path::Path::new(p)
                        .parent()
                        .and_then(|d| d.file_name())
                        .and_then(|n| n.to_string_lossy().split('.').next().map(|s| s.to_string()))
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0)
                })
                .collect();
            assert!(
                v.windows(2).all(|w| w[0] >= w[1]),
                "bundled versions must sort newest-first: {v:?}"
            );
        }
        // Candidates are absolute paths, never a launcher that pins its own
        // profile (an xrdp wrapper would hand the launch to the desktop
        // browser and drop the proxy flags).
        assert!(cands.iter().all(|c| c.starts_with('/')), "{cands:?}");
        assert!(
            cands.iter().all(|c| !pins_profile(std::path::Path::new(c))),
            "{cands:?}"
        );
        // The arguments preconfigure the proxy, use the per-port profile, and
        // open a normal window (address bar and tabs) on the start URL.
        let args = browser_args(8080, false, "about:blank");
        assert_eq!(
            args[0], "--proxy-server=http://127.0.0.1:8080",
            "proxy preconfigured"
        );
        assert!(
            args.iter()
                .any(|a| a == &format!("--user-data-dir={}", browser_profile(8080).display())),
            "per-port profile"
        );
        assert_ne!(
            browser_profile(8080),
            browser_profile(8081),
            "one instance per proxy port"
        );
        assert!(!args.iter().any(|a| a == "--no-sandbox"));
        // Loopback targets must not bypass the proxy (Burp passes the same).
        assert!(args.iter().any(|a| a == "--proxy-bypass-list=<-loopback>"));
        assert!(args.iter().any(|a| a == "--disable-background-networking"));
        assert!(
            browser_args(8080, true, "about:blank")
                .iter()
                .any(|a| a == "--no-sandbox"),
            "root needs --no-sandbox"
        );
        // Burp's own embedded-browser flags (burp.Zi9a.java:57).
        assert!(args.iter().any(|a| a == "--class=burp-browser"));
        assert!(args.iter().any(|a| a == "--ignore-certificate-errors"));
        assert!(args.last().is_some_and(|a| a == "about:blank"), "start URL");
        assert!(
            !args.iter().any(|a| a.starts_with("--app")),
            "an app window has no address bar or tabs"
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn profile_pinning_wrappers_and_stale_locks() {
        let d = std::env::temp_dir().join(format!("wp-browser-test-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let wrapper = d.join("chromium");
        std::fs::write(
            &wrapper,
            "#!/bin/sh\nexec /usr/bin/chromium --user-data-dir=\"$HOME/x\" \"$@\"\n",
        )
        .unwrap();
        assert!(pins_profile(&wrapper));
        let launcher = d.join("chromium2");
        std::fs::write(
            &launcher,
            "#!/bin/sh\nexec /usr/lib/chromium/chromium \"$@\"\n",
        )
        .unwrap();
        assert!(!pins_profile(&launcher));
        // A lock held by a dead pid on this host is removed; a live one stays.
        let host = std::fs::read_to_string("/proc/sys/kernel/hostname")
            .unwrap_or_default()
            .trim()
            .to_string();
        let lock = d.join("SingletonLock");
        std::os::unix::fs::symlink(format!("{host}-999999999"), &lock).unwrap();
        clear_stale_lock(&d);
        assert!(
            std::fs::symlink_metadata(&lock).is_err(),
            "stale lock removed"
        );
        std::os::unix::fs::symlink(format!("{host}-{}", std::process::id()), &lock).unwrap();
        clear_stale_lock(&d);
        assert!(std::fs::symlink_metadata(&lock).is_ok(), "live lock kept");
        let _ = std::fs::remove_dir_all(&d);
    }
}
