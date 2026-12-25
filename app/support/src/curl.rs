//! Downloads through the system's `curl`: HTTPS only, the certificate
//! checked (WebProbe's own upstream client does not, by design, as a testing
//! proxy), and the usual proxy variables honoured.

use std::path::Path;
use std::process::{Command, Stdio};

/// Why a download failed.
#[derive(Debug)]
pub enum CurlError {
    NotInstalled,
    Start(std::io::Error),
    /// What curl said.
    Failed(String),
}

impl std::fmt::Display for CurlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CurlError::NotInstalled => {
                f.write_str("curl is not installed; WebProbe needs it to download")
            }
            CurlError::Start(e) => write!(f, "could not run curl: {e}"),
            CurlError::Failed(said) => f.write_str(said),
        }
    }
}

impl std::error::Error for CurlError {}

/// How much a download may take.
#[derive(Clone, Copy, Debug)]
pub struct Limit {
    pub bytes: u64,
    pub seconds: u32,
}

/// The body of `url`, redirects followed.
pub fn get(url: &str, limit: Limit) -> Result<Vec<u8>, CurlError> {
    run(command(url, None, limit))
}

/// [`get`] into the file `to`.
pub fn save(url: &str, to: &Path, limit: Limit) -> Result<(), CurlError> {
    run(command(url, Some(to), limit)).map(|_| ())
}

fn command(url: &str, to: Option<&Path>, limit: Limit) -> Command {
    let mut cmd = crate::program::command("curl");
    // Not the window's own renderer and runtime folder (#1682).
    crate::child_env::restore(&mut cmd);
    // --disable must come first: it keeps the user's ~/.curlrc (insecure, a
    // proxy) away from downloads that are loaded as code (#1676).
    cmd.args(["--disable", "--silent", "--show-error", "--fail"])
        .args(["--location", "--proto", "=https"])
        .args(["--max-time", &limit.seconds.to_string()])
        .args(["--max-filesize", &limit.bytes.to_string()]);
    if let Some(to) = to {
        cmd.arg("--output").arg(to);
    }
    cmd.arg("--").arg(url).stdin(Stdio::null());
    cmd
}

fn run(mut cmd: Command) -> Result<Vec<u8>, CurlError> {
    let out = cmd.output().map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => CurlError::NotInstalled,
        _ => CurlError::Start(e),
    })?;
    if !out.status.success() {
        let said = String::from_utf8_lossy(&out.stderr);
        let said = said.trim().trim_start_matches("curl: ");
        return Err(CurlError::Failed(said.to_string()));
    }
    Ok(out.stdout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn curl_reads_no_configuration_and_the_address_is_no_option() {
        let limit = Limit {
            bytes: 7,
            seconds: 3,
        };
        let cmd = command("--url=x", Some(Path::new("/tmp/x")), limit);
        let args: Vec<_> = cmd.get_args().map(|a| a.to_str().unwrap()).collect();
        assert_eq!(args[0], "--disable");
        assert_eq!(
            args[args.len() - 4..],
            ["--output", "/tmp/x", "--", "--url=x"]
        );
        let after = |name: &str| args[args.iter().position(|a| *a == name).unwrap() + 1];
        assert_eq!(after("--proto"), "=https");
        assert_eq!((after("--max-time"), after("--max-filesize")), ("3", "7"));
    }
}
