//! The environment a child process starts with.
//!
//! The desktop app edits a few variables of its own process before its window
//! opens (the `webprobe-glenv` crate: the renderer and, on WSL, the runtime
//! directory). Those edits are for its window alone. A browser, an extension's
//! JVM or another WebProbe window has to start with what the user set (#1682).

use std::ffi::OsString;
use std::process::Command;
use std::sync::OnceLock;

/// A variable this process changed, and what it was before (`None`: not set).
pub type Original = (&'static str, Option<OsString>);

static ORIGINALS: OnceLock<Vec<Original>> = OnceLock::new();

/// Record what the startup edits replaced. The first call counts.
pub fn remember(originals: Vec<Original>) {
    let _ = ORIGINALS.set(originals);
}

/// Give `cmd` the user's own values of the variables this process changed.
pub fn restore(cmd: &mut Command) {
    restore_from(ORIGINALS.get().map_or(&[], Vec::as_slice), cmd);
}

fn restore_from(originals: &[Original], cmd: &mut Command) {
    for (name, value) in originals {
        match value {
            Some(value) => cmd.env(name, value),
            None => cmd.env_remove(name),
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_child_gets_the_users_values_back() {
        let mut cmd = Command::new("true");
        cmd.env("KEPT", "1");
        restore_from(
            &[
                ("XDG_RUNTIME_DIR", Some("/run/user/1000".into())),
                ("GALLIUM_DRIVER", None),
            ],
            &mut cmd,
        );
        let envs: Vec<_> = cmd.get_envs().collect();
        assert_eq!(
            envs,
            [
                ("GALLIUM_DRIVER".as_ref(), None),
                ("KEPT".as_ref(), Some("1".as_ref())),
                ("XDG_RUNTIME_DIR".as_ref(), Some("/run/user/1000".as_ref())),
            ]
        );
    }
}
