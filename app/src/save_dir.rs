//! #1702: the one default folder for saves and exports. It is the folder
//! used last (kept across runs in `ui.json`), else the open project file's
//! folder, else the platform's Documents folder, else Downloads, else the
//! home folder. The process working directory is only the last resort: a
//! desktop launcher starts WebProbe in `/` or wherever it happens to be.
//!
//! A leaf module: it knows the user preferences and nothing of the UI.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// The folders [`choose`] picks from, best first. All are inputs, so the
/// order is tested without the real home folder.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Candidates {
    /// The folder a save or export last went to.
    pub last: Option<PathBuf>,
    /// The open project file (the file, not its folder).
    pub project_file: Option<PathBuf>,
    pub documents: Option<PathBuf>,
    pub downloads: Option<PathBuf>,
    pub home: Option<PathBuf>,
    /// The process working directory, the last resort.
    pub cwd: Option<PathBuf>,
}

/// A folder a save may default to: absolute, existing, and not a file
/// system root (`/`, `C:\`).
fn usable(dir: &Path) -> bool {
    dir.is_absolute() && dir.parent().is_some() && dir.is_dir()
}

/// The default folder among `c`: the first usable one of last used, the
/// project file's folder, Documents, Downloads and home. Only when none of
/// those exists, the working directory (whatever it is), else `.`.
pub fn choose(c: &Candidates) -> PathBuf {
    let project_dir = c
        .project_file
        .as_deref()
        .and_then(Path::parent)
        .map(Path::to_path_buf);
    [&c.last, &project_dir, &c.documents, &c.downloads, &c.home]
        .into_iter()
        .flatten()
        .find(|d| usable(d))
        .cloned()
        .or_else(|| c.cwd.clone())
        .unwrap_or_else(|| PathBuf::from("."))
}

/// A folder named in an XDG `user-dirs.dirs` file, e.g.
/// `XDG_DOCUMENTS_DIR="$HOME/Papers"`. A value must be absolute or start
/// with `$HOME/`, as the format requires.
fn xdg_user_dir(text: &str, key: &str, home: &Path) -> Option<PathBuf> {
    text.lines().find_map(|line| {
        let value = line
            .trim()
            .strip_prefix(key)?
            .trim_start()
            .strip_prefix('=')?;
        let value = value.trim().trim_matches('"');
        if let Some(rest) = value.strip_prefix("$HOME/") {
            Some(home.join(rest))
        } else if value.starts_with('/') {
            Some(PathBuf::from(value))
        } else {
            None
        }
    })
}

/// The user's home, Documents and Downloads folders on this platform.
fn platform_dirs() -> (Option<PathBuf>, Option<PathBuf>, Option<PathBuf>) {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|h| !h.is_empty())
        .map(PathBuf::from);
    let Some(h) = &home else {
        return (None, None, None);
    };
    // Linux desktops name (and translate) these folders in user-dirs.dirs.
    let xdg = if cfg!(all(unix, not(target_os = "macos"))) {
        let config = std::env::var_os("XDG_CONFIG_HOME")
            .filter(|c| !c.is_empty())
            .map_or_else(|| h.join(".config"), PathBuf::from);
        std::fs::read_to_string(config.join("user-dirs.dirs")).unwrap_or_default()
    } else {
        String::new()
    };
    let named = |key: &str, fallback: &str| {
        xdg_user_dir(&xdg, key, h)
            // An unset XDG folder is written as the home folder itself.
            .filter(|d| d != h)
            .unwrap_or_else(|| h.join(fallback))
    };
    let documents = named("XDG_DOCUMENTS_DIR", "Documents");
    let downloads = named("XDG_DOWNLOAD_DIR", "Downloads");
    (home, Some(documents), Some(downloads))
}

fn project_slot() -> &'static Mutex<Option<PathBuf>> {
    static SLOT: Mutex<Option<PathBuf>> = Mutex::new(None);
    &SLOT
}

/// Tell this module which project file is open (empty: none). Cheap; the
/// app calls it every frame.
pub fn set_project(path: &str) {
    let path = path.trim();
    let mut slot = project_slot()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let same = match slot.as_deref() {
        Some(p) => p == Path::new(path),
        None => path.is_empty(),
    };
    if !same {
        *slot = (!path.is_empty()).then(|| absolute(Path::new(path)));
    }
}

/// `path` as an absolute path (a relative one is in the working directory,
/// where it would be written).
fn absolute(path: &Path) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
}

/// The folder a save or export starts in. See the module text for the order.
pub fn default_dir() -> PathBuf {
    let (home, documents, downloads) = platform_dirs();
    choose(&Candidates {
        last: crate::ui_prefs::with(|p| p.last_save_dir.clone()).map(PathBuf::from),
        project_file: project_slot()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone(),
        documents,
        downloads,
        home,
        cwd: std::env::current_dir().ok(),
    })
}

/// `name` in the default folder, as text for a path field.
pub fn default_path(name: &str) -> String {
    default_dir().join(name).display().to_string()
}

/// `path` in full, for a result message: a relative path is spelled out
/// from the working directory, where it was written.
pub fn full_path(path: &str) -> String {
    absolute(Path::new(path.trim())).display().to_string()
}

/// The folder to remember for a file written at `file`: its folder, made
/// absolute. None when that is not a folder a save may default to.
fn folder_of(file: &Path) -> Option<PathBuf> {
    let dir = absolute(file).parent()?.to_path_buf();
    usable(&dir).then_some(dir)
}

/// Remember the folder of a file just saved or exported, for the next save
/// (and the next run).
pub fn remember(file: impl AsRef<Path>) {
    if let Some(dir) = folder_of(file.as_ref()) {
        remember_dir(dir);
    }
}

/// Remember `dir` itself as the folder used last.
pub fn remember_dir(dir: impl AsRef<Path>) {
    let dir = absolute(dir.as_ref());
    if !usable(&dir) {
        return;
    }
    let dir = dir.display().to_string();
    if crate::ui_prefs::with(|p| p.last_save_dir.as_deref() == Some(dir.as_str())) {
        return;
    }
    // Tests share the process-wide preferences and must not write the
    // user's ui.json.
    if cfg!(test) {
        return;
    }
    crate::ui_prefs::set_last_save_dir(dir);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fresh folder under the system temp folder, removed on drop.
    struct Temp(PathBuf);

    impl Temp {
        fn new(tag: &str) -> Temp {
            for n in 0.. {
                let dir = std::env::temp_dir()
                    .join(format!("wp-save-dir-{tag}-{}-{n}", std::process::id()));
                if std::fs::create_dir(&dir).is_ok() {
                    // Compare against what the OS reports (/tmp may be a link).
                    return Temp(dir.canonicalize().unwrap());
                }
            }
            unreachable!()
        }

        fn dir(&self, name: &str) -> PathBuf {
            let d = self.0.join(name);
            std::fs::create_dir_all(&d).unwrap();
            d
        }
    }

    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn all(t: &Temp) -> Candidates {
        Candidates {
            last: Some(t.dir("last")),
            project_file: Some(t.dir("project").join("p.wprobe")),
            documents: Some(t.dir("home/Documents")),
            downloads: Some(t.dir("home/Downloads")),
            home: Some(t.dir("home")),
            cwd: Some(t.dir("cwd")),
        }
    }

    #[test]
    fn the_folder_is_chosen_in_order() {
        let t = Temp::new("order");
        let mut c = all(&t);
        assert_eq!(choose(&c), t.0.join("last"));
        c.last = None;
        assert_eq!(choose(&c), t.0.join("project"), "the project's folder");
        c.project_file = None;
        assert_eq!(choose(&c), t.0.join("home/Documents"));
        c.documents = None;
        assert_eq!(choose(&c), t.0.join("home/Downloads"));
        c.downloads = None;
        assert_eq!(choose(&c), t.0.join("home"));
        c.home = None;
        assert_eq!(choose(&c), t.0.join("cwd"), "only now the working dir");
        c.cwd = None;
        assert_eq!(choose(&c), PathBuf::from("."));
    }

    #[test]
    fn a_missing_root_or_relative_folder_is_skipped() {
        let t = Temp::new("skip");
        let mut c = all(&t);
        // The last folder was deleted since: fall through to the project.
        c.last = Some(t.0.join("gone"));
        assert_eq!(choose(&c), t.0.join("project"));
        // A root is never a default, and neither is a relative folder.
        let root = t.0.ancestors().last().unwrap().to_path_buf();
        c.last = Some(root.clone());
        c.project_file = Some(root.join("p.wprobe"));
        c.documents = Some(PathBuf::from("Documents"));
        assert_eq!(choose(&c), t.0.join("home/Downloads"));
        // A file where a folder should be is not a folder.
        let file = t.0.join("file");
        std::fs::write(&file, b"").unwrap();
        c.downloads = Some(file);
        assert_eq!(choose(&c), t.0.join("home"));
        // The working directory is not used while anything else exists,
        // and is taken as it is (even a root) when nothing else does.
        c.home = None;
        c.cwd = Some(root.clone());
        assert_eq!(choose(&c), root);
    }

    #[test]
    fn the_folder_remembered_is_the_files_own() {
        let t = Temp::new("remember");
        let out = t.dir("out");
        assert_eq!(folder_of(&out.join("report.html")), Some(out));
        assert_eq!(folder_of(&t.0.join("gone").join("a.csv")), None);
        let root = t.0.ancestors().last().unwrap();
        assert_eq!(folder_of(&root.join("a.csv")), None, "never a root");
    }

    #[test]
    fn xdg_user_dirs_are_read() {
        let home = Path::new("/home/u");
        let text = "# comment\nXDG_DOWNLOAD_DIR=\"$HOME/Téléchargements\"\n\
                    XDG_DOCUMENTS_DIR=\"/data/docs\"\nXDG_MUSIC_DIR=\"relative\"\n";
        assert_eq!(
            xdg_user_dir(text, "XDG_DOWNLOAD_DIR", home),
            Some(PathBuf::from("/home/u/Téléchargements"))
        );
        assert_eq!(
            xdg_user_dir(text, "XDG_DOCUMENTS_DIR", home),
            Some(PathBuf::from("/data/docs"))
        );
        assert_eq!(xdg_user_dir(text, "XDG_MUSIC_DIR", home), None);
        assert_eq!(xdg_user_dir(text, "XDG_DESKTOP_DIR", home), None);
    }
}
