//! Confining what a child process may write (Linux Landlock).
//!
//! Third-party extension jars run in a JVM that WebProbe starts. They need
//! to read widely and use the network, but nothing they do should be able
//! to rewrite the user's shell profile, SSH keys or other configuration.
//! `confine_writes` lets the child write only under the directories given;
//! reads and the network are not restricted.
//!
//! Best effort: on a kernel without Landlock (before 5.13, or with it
//! disabled) and on other systems the child starts unconfined. `supported`
//! tells which.

#[cfg(target_os = "linux")]
use std::path::Path;
use std::path::PathBuf;

/// True when this kernel enforces Landlock rules.
pub fn supported() -> bool {
    #[cfg(target_os = "linux")]
    {
        use landlock::{ABI, AccessFs, CompatLevel, Compatible, Ruleset, RulesetAttr};
        Ruleset::default()
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(AccessFs::from_write(ABI::V1))
            .and_then(|r| r.create())
            .is_ok()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// The directories a confined child of this user may write in besides its
/// own: the temporary directory, `/dev` (`/dev/null`, the terminal) and the
/// visible directories of the home directory (Documents, Downloads, a
/// projects folder), so "save to file" in an extension keeps working. Dot
/// directories (`.ssh`, `.config`, `.local`) and files directly in the home
/// directory (`.bashrc`, `.profile`) stay read-only.
pub fn default_writable() -> Vec<PathBuf> {
    let mut dirs = vec![std::env::temp_dir(), PathBuf::from("/dev")];
    let home = std::env::var_os("HOME").map(PathBuf::from);
    if let Some(entries) = home.as_deref().and_then(|h| std::fs::read_dir(h).ok()) {
        for entry in entries.flatten() {
            let hidden = entry.file_name().to_string_lossy().starts_with('.');
            if !hidden && entry.path().is_dir() {
                dirs.push(entry.path());
            }
        }
    }
    dirs
}

/// Make `cmd`'s child able to write only under `writable` (directories that
/// do not exist are skipped). Returns false when nothing could be set up,
/// in which case the child starts unconfined.
pub fn confine_writes(cmd: &mut std::process::Command, writable: &[PathBuf]) -> bool {
    #[cfg(target_os = "linux")]
    {
        linux::confine_writes(cmd, writable)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (cmd, writable);
        false
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::{Path, PathBuf};
    use landlock::{
        ABI, AccessFs, Ruleset, RulesetAttr, RulesetCreated, RulesetCreatedAttr, path_beneath_rules,
    };
    use std::os::unix::process::CommandExt;

    /// Write, create, remove, rename and truncate. Device ioctls are left
    /// alone: restricting them breaks terminals for no gain here.
    const ABI_USED: ABI = ABI::V3;

    fn ruleset(writable: &[PathBuf]) -> Option<RulesetCreated> {
        let access = AccessFs::from_write(ABI_USED);
        let existing: Vec<&Path> = writable
            .iter()
            .map(PathBuf::as_path)
            .filter(|p| p.exists())
            .collect();
        Ruleset::default()
            .handle_access(access)
            .ok()?
            .create()
            .ok()?
            .add_rules(path_beneath_rules(existing, access))
            .ok()
    }

    pub fn confine_writes(cmd: &mut std::process::Command, writable: &[PathBuf]) -> bool {
        // Every path is opened here, in the parent: after fork only the
        // two system calls of `restrict_self` run.
        let Some(rules) = ruleset(writable) else {
            return false;
        };
        let mut rules = Some(rules);
        // SAFETY: the closure runs in the forked child before exec. It
        // takes an already-built ruleset and calls prctl(2) and
        // landlock_restrict_self(2); it does not allocate or lock.
        unsafe {
            cmd.pre_exec(move || {
                if let Some(rules) = rules.take() {
                    // A kernel without Landlock reports "not enforced",
                    // which is not an error: the child runs unconfined.
                    rules
                        .restrict_self()
                        .map_err(|e| std::io::Error::other(e.to_string()))?;
                }
                Ok(())
            });
        }
        true
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "webprobe-sandbox-{name}-{}-{}",
            std::process::id(),
            crate::util::rnd_id(6)
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_confined_child_writes_only_where_allowed() {
        let (allowed, forbidden) = (dir("allowed"), dir("forbidden"));
        std::fs::write(forbidden.join("existing"), "keep").unwrap();
        let script = format!(
            "echo ok > '{a}/new'; echo no > '{f}/new'; echo no > '{f}/existing'; \
             rm -f '{f}/existing'; cat '{f}/existing'",
            a = allowed.display(),
            f = forbidden.display()
        );
        let mut cmd = std::process::Command::new("sh");
        cmd.arg("-c").arg(script);
        let set_up = confine_writes(&mut cmd, &[allowed.clone(), PathBuf::from("/dev")]);
        let out = cmd.output().expect("the child still starts");
        // Allowed writes always work, confined or not.
        assert_eq!(
            std::fs::read_to_string(allowed.join("new")).unwrap(),
            "ok\n"
        );
        if supported() {
            assert!(set_up);
            assert!(!forbidden.join("new").exists(), "create outside is refused");
            assert_eq!(
                std::fs::read_to_string(forbidden.join("existing")).unwrap(),
                "keep",
                "overwrite and delete outside are refused"
            );
            // Reading is not restricted.
            assert_eq!(String::from_utf8_lossy(&out.stdout), "keep");
        }
        let _ = std::fs::remove_dir_all(allowed);
        let _ = std::fs::remove_dir_all(forbidden);
    }

    #[test]
    fn default_writable_leaves_dot_directories_out() {
        let dirs = default_writable();
        assert!(dirs.contains(&std::env::temp_dir()));
        assert!(dirs.iter().all(|d| {
            !d.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with('.'))
        }));
    }

    #[test]
    fn a_missing_directory_does_not_stop_the_child() {
        let mut cmd = std::process::Command::new("true");
        confine_writes(&mut cmd, &[PathBuf::from("/nonexistent/webprobe")]);
        assert!(cmd.status().unwrap().success());
    }
}
