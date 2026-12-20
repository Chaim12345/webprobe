//! Socket path shared by egui-mcp-client and egui-mcp-server.
//!
//! `EGUI_MCP_SOCKET` wins. Otherwise, when `XDG_RUNTIME_DIR` is set, the path
//! is `$XDG_RUNTIME_DIR/egui-mcp.sock` via `egui_mcp_protocol::default_socket_path`
//! (the same call the server has always made). When that variable is unset,
//! both sides use `egui-mcp.sock` inside a user-private directory instead of
//! the world-writable temp dir.

use std::ffi::OsStr;
use std::path::PathBuf;

/// The IPC socket for this process.
pub fn socket_path_from_env() -> PathBuf {
    if let Some(explicit) = std::env::var_os("EGUI_MCP_SOCKET").filter(|v| !v.is_empty()) {
        return PathBuf::from(explicit);
    }
    if std::env::var_os("XDG_RUNTIME_DIR").is_some_and(|v| !v.is_empty()) {
        return egui_mcp_protocol::default_socket_path();
    }
    fallback_socket_path()
}

/// `egui-mcp.sock` in a per-user directory. The client creates that directory
/// mode `0o700` before it binds.
pub fn fallback_socket_path() -> PathBuf {
    resolve_socket_path(
        None,
        None,
        std::env::var_os("HOME").as_deref(),
        current_uid(),
    )
}

/// Pure path rule used by tests and by [`socket_path_from_env`].
///
/// `xdg_runtime_dir` is joined as `{dir}/egui-mcp.sock`. The live resolver
/// does not call this branch: it delegates to the protocol crate so a set
/// `XDG_RUNTIME_DIR` stays byte-compatible with egui-mcp-server.
pub fn resolve_socket_path(
    explicit: Option<&OsStr>,
    xdg_runtime_dir: Option<&OsStr>,
    home: Option<&OsStr>,
    uid: u32,
) -> PathBuf {
    if let Some(explicit) = explicit.filter(|v| !v.is_empty()) {
        return PathBuf::from(explicit);
    }
    if let Some(xdg) = xdg_runtime_dir.filter(|v| !v.is_empty()) {
        return PathBuf::from(xdg).join("egui-mcp.sock");
    }
    private_runtime_dir(home, uid).join("egui-mcp.sock")
}

fn private_runtime_dir(home: Option<&OsStr>, uid: u32) -> PathBuf {
    if let Some(home) = home.filter(|home| !home.is_empty()) {
        return PathBuf::from(home)
            .join(".local")
            .join("state")
            .join("egui-mcp");
    }
    std::env::temp_dir().join(format!("egui-mcp-{uid}"))
}

fn current_uid() -> u32 {
    #[cfg(unix)]
    {
        unsafe extern "C" {
            fn getuid() -> u32;
        }
        unsafe { getuid() }
    }
    #[cfg(not(unix))]
    {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;
    use std::path::PathBuf;

    #[test]
    fn explicit_socket_and_xdg_runtime_dir_stay_compatible() {
        let explicit = resolve_socket_path(
            Some(OsStr::new("/tmp/custom.sock")),
            Some(OsStr::new("/run/user/1")),
            Some(OsStr::new("/home/a")),
            4,
        );
        assert_eq!(explicit, PathBuf::from("/tmp/custom.sock"));

        let xdg = resolve_socket_path(
            None,
            Some(OsStr::new("/run/user/1")),
            Some(OsStr::new("/home/a")),
            4,
        );
        assert_eq!(xdg, PathBuf::from("/run/user/1/egui-mcp.sock"));
    }

    #[test]
    fn missing_xdg_runtime_dir_uses_a_private_directory() {
        let home = resolve_socket_path(None, None, Some(OsStr::new("/home/a")), 4);
        assert_eq!(
            home,
            PathBuf::from("/home/a/.local/state/egui-mcp/egui-mcp.sock")
        );
        let bare = resolve_socket_path(None, None, None, 4);
        assert_eq!(
            bare,
            std::env::temp_dir()
                .join("egui-mcp-4")
                .join("egui-mcp.sock")
        );
    }
}
