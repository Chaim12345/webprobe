//! Moving, replacing and deleting files (#1783): the one place that does it.
//!
//! Windows refuses to delete, rename or replace a file while somebody has it
//! open without allowing that. A virus scanner or an indexer may, for a moment,
//! with any file, so there these try again for a short time. That does not
//! help when WebProbe has the file open itself: close it first. An open
//! project is such a file, as SQLite opens its files that way.
//!
//! `scripts/arch-gate.py` counts what the product's code calls of the standard
//! library's own functions for this, so new callers come here.

use std::io::{Error, ErrorKind, Result, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// How long to wait before each further try: 0.6 seconds in all, since a
/// person may be waiting.
const WAITS: [Duration; 6] = [
    Duration::from_millis(10),
    Duration::from_millis(20),
    Duration::from_millis(40),
    Duration::from_millis(80),
    Duration::from_millis(160),
    Duration::from_millis(300),
];

/// The error says that somebody else has the file open.
fn is_held(e: &Error) -> bool {
    // 5 is "access denied" and 32 a sharing violation, for which the standard
    // library has no kind.
    cfg!(windows) && matches!(e.raw_os_error(), Some(5 | 32))
}

fn patiently(attempt: impl FnMut() -> Result<()>) -> Result<()> {
    crate::retry::patiently(&WAITS, is_held, attempt)
}

/// Give the file or directory `from` the name `to`, in place of a file that
/// has it.
pub fn replace(from: &Path, to: &Path) -> Result<()> {
    patiently(|| std::fs::rename(from, to))
}

/// Delete a file.
pub fn remove(path: &Path) -> Result<()> {
    patiently(|| std::fs::remove_file(path))
}

/// Delete a file this process has open: tried once, since waiting for
/// ourselves is of no use.
pub fn unlink(path: &Path) -> Result<()> {
    std::fs::remove_file(path)
}

/// Give the finished file `temporary` the name `out` without replacing a file
/// that is there, a dangling link included: `AlreadyExists` then. It may keep
/// its old name too.
pub fn place(temporary: &Path, out: &Path) -> Result<()> {
    place_with(temporary, out, std::fs::hard_link(temporary, out))
}

/// [`place`], after the try to make a hard link.
fn place_with(temporary: &Path, out: &Path, linked: Result<()>) -> Result<()> {
    match linked {
        Err(e) if e.kind() != ErrorKind::AlreadyExists => {
            // A file system without links (exFAT, some network drives): claim
            // the name with an empty file of our own, which is then replaced.
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(out)?;
            replace(temporary, out).inspect_err(|_| {
                let _ = remove(out);
            })
        }
        done => done,
    }
}

/// Write `bytes` to `path` through a new file beside it that takes its name
/// once it is on disk: a reader sees the old file or the whole new one, and a
/// failure leaves the old one as it was. A symlink at `path` is replaced, not
/// followed.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    write(path, false, |file| file.write_all(bytes))
}

/// [`write_atomic`] for files that hold secrets: only the owner can read the
/// file, from its creation on (mode 0600). That is so on Unix; elsewhere it has
/// the folder's permissions.
pub fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    write(path, true, |file| file.write_all(bytes))
}

/// [`write_private_atomic`] for what is too large to hold in memory: `fill`
/// writes it piece by piece, and an error of its own leaves the old file too.
pub fn write_private_atomic_with<T>(
    path: &Path,
    fill: impl FnOnce(&mut dyn std::io::Write) -> Result<T>,
) -> Result<T> {
    write(path, true, |file| {
        let mut buffered = std::io::BufWriter::new(file);
        let filled = fill(&mut buffered)?;
        buffered.flush()?;
        Ok(filled)
    })
}

fn write<T>(
    path: &Path,
    private: bool,
    fill: impl FnOnce(&mut std::fs::File) -> Result<T>,
) -> Result<T> {
    if path.file_name().is_none() {
        return Err(Error::new(ErrorKind::InvalidInput, "no file name"));
    }
    let (temporary, mut file) = create_beside(path, private)?;
    let written = (|| {
        // The umask can clear owner bits of the mode given at creation.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if private {
                file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            }
        }
        let filled = fill(&mut file)?;
        file.sync_all()?;
        Ok(filled)
    })();
    drop(file);
    written
        .and_then(|filled| replace(&temporary, path).map(|()| filled))
        .inspect_err(|_| {
            let _ = remove(&temporary);
        })
}

/// A new file in the folder of `path`. Its name is short and its own, not made
/// from that of `path`, which may be near the length limit; when it is taken (a
/// stale or planted file, never opened) another one is tried.
fn create_beside(path: &Path, private: bool) -> Result<(PathBuf, std::fs::File)> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let folder = match path.parent() {
        Some(folder) if !folder.as_os_str().is_empty() => folder,
        _ => Path::new("."),
    };
    let mut attempt = 0;
    loop {
        let temporary = folder.join(format!(
            ".wp-{:x}-{:x}-{:x}.tmp",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed),
            rand::random::<u32>()
        ));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            if private {
                options.mode(0o600);
            }
        }
        #[cfg(not(unix))]
        let _ = private;
        match options.open(&temporary) {
            Ok(file) => return Ok((temporary, file)),
            Err(e) if e.kind() == ErrorKind::AlreadyExists && attempt < 16 => attempt += 1,
            Err(e) => return Err(e),
        }
    }
}

/// A file name for a saved entry called `name` (path separators and characters
/// Windows refuses become `_`).
pub fn file_name_for(name: &str) -> String {
    let stem: String = name
        .trim()
        .chars()
        .map(|c| {
            if "/\\:*?\"<>|".contains(c) || c.is_control() {
                '_'
            } else {
                c
            }
        })
        .collect();
    format!(
        "{}.json",
        if stem.is_empty() || stem == "." || stem == ".." {
            "_".to_string()
        } else {
            stem
        }
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Folder(PathBuf);

    impl Folder {
        fn new() -> Self {
            let name = format!("wp-files-{:016x}", rand::random::<u64>());
            let folder = std::env::temp_dir().join(name);
            std::fs::create_dir_all(&folder).unwrap();
            Folder(folder)
        }

        /// A file of that name and content in it.
        fn file(&self, name: &str, text: &str) -> PathBuf {
            let path = self.0.join(name);
            std::fs::write(&path, text).unwrap();
            path
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn text(path: &Path) -> String {
        std::fs::read_to_string(path).unwrap()
    }

    #[test]
    fn a_held_file_is_tried_again_for_a_bounded_time() {
        let held = |e: &Error| e.kind() == ErrorKind::PermissionDenied;
        let run = |free_after: usize, error: ErrorKind| {
            let (mut waited, mut tries) = (Duration::ZERO, 0);
            let done = crate::retry::with(
                &WAITS,
                held,
                |pause| waited += pause,
                || {
                    tries += 1;
                    if tries > free_after {
                        Ok(())
                    } else {
                        Err(error.into())
                    }
                },
            );
            (done.map_err(|e| e.kind()), tries, waited.as_millis())
        };
        let denied = ErrorKind::PermissionDenied;
        assert_eq!(run(0, denied), (Ok(()), 1, 0));
        assert_eq!(run(2, denied), (Ok(()), 3, 30));
        assert_eq!(run(99, denied), (Err(denied), 7, 610), "it gives up");
        let gone = ErrorKind::NotFound;
        assert_eq!(run(99, gone), (Err(gone), 1, 0), "no wait helps");
    }

    #[test]
    fn a_written_file_replaces_the_old_one_and_leaves_nothing_beside_it() {
        let folder = Folder::new();
        let path = folder.file("settings.json", "old");
        write_atomic(&path, b"new").unwrap();
        assert_eq!(text(&path), "new");
        // A folder cannot be replaced: the error is reported.
        let taken = folder.0.join("folder");
        std::fs::create_dir(&taken).unwrap();
        assert!(write_atomic(&taken, b"new").is_err());
        assert_eq!(std::fs::read_dir(&folder.0).unwrap().count(), 2);
    }

    /// #1838: a new project on a drive without hard links.
    #[test]
    fn a_file_written_in_pieces_replaces_the_old_one_only_when_it_is_whole() {
        let folder = Folder::new();
        let path = folder.file("out.txt", "old");
        let failed: Result<()> = write_private_atomic_with(&path, |out| {
            out.write_all(b"half")?;
            Err(Error::other("stopped"))
        });
        assert!(failed.is_err());
        assert_eq!(text(&path), "old");
        let pieces = write_private_atomic_with(&path, |out| {
            out.write_all(b"one ")?;
            out.write_all(b"two")?;
            Ok(2)
        });
        assert_eq!(pieces.unwrap(), 2);
        assert_eq!(text(&path), "one two");
        assert_eq!(
            std::fs::read_dir(path.parent().unwrap()).unwrap().count(),
            1
        );
    }

    #[test]
    fn a_file_is_placed_without_hard_links_and_never_over_another() {
        let no_links = || Err(ErrorKind::Unsupported.into());
        let folder = Folder::new();
        let (made, out) = (folder.file("made", "new"), folder.0.join("out"));
        place_with(&made, &out, no_links()).unwrap();
        assert_eq!(text(&out), "new");
        let made = folder.file("made", "newer");
        let refused = place_with(&made, &out, no_links()).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::AlreadyExists);
        assert_eq!(text(&out), "new");
        // Nothing to place: the name is free again.
        std::fs::remove_file(&out).unwrap();
        std::fs::remove_file(&made).unwrap();
        assert!(place_with(&made, &out, no_links()).is_err());
        assert!(!out.exists());
    }

    /// A handle that lets nobody else at the file, as a virus scanner has it.
    #[cfg(windows)]
    fn hold(path: &Path) -> std::fs::File {
        use std::os::windows::fs::OpenOptionsExt;
        let mut options = std::fs::OpenOptions::new();
        options.read(true).share_mode(0).open(path).unwrap()
    }

    #[cfg(windows)]
    #[test]
    fn a_file_held_for_a_moment_is_replaced_and_deleted() {
        let folder = Folder::new();
        let (new, out) = (folder.file("new", "new"), folder.file("out", "old"));
        for step in [
            &(|| replace(&new, &out)) as &dyn Fn() -> Result<()>,
            &|| remove(&out),
        ] {
            let held = hold(&out);
            std::thread::scope(|scope| {
                scope.spawn(move || {
                    std::thread::sleep(Duration::from_millis(60));
                    drop(held);
                });
                step().unwrap();
            });
        }
        assert!(!new.exists() && !out.exists());
    }

    #[cfg(windows)]
    #[test]
    fn a_file_that_stays_held_is_an_error() {
        let folder = Folder::new();
        let (new, out) = (folder.file("new", "new"), folder.file("out", "old"));
        let held = hold(&out);
        assert!(is_held(&replace(&new, &out).unwrap_err()));
        assert!(is_held(&remove(&out).unwrap_err()));
        drop(held);
        assert_eq!((text(&new), text(&out)), ("new".into(), "old".into()));
    }
}
