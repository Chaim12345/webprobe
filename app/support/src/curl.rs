//! Downloads through the system's `curl`: HTTPS only, the certificate
//! checked (WebProbe's own upstream client does not, by design, as a testing
//! proxy), and the usual proxy variables honoured.

use std::io::Read;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;

use crate::sync::Mutex;

/// Why a download failed.
#[derive(Debug)]
pub enum CurlError {
    NotInstalled,
    Start(std::io::Error),
    /// What curl said.
    Failed(String),
}

impl CurlError {
    /// The server has nothing at the address.
    pub fn is_not_found(&self) -> bool {
        matches!(self, CurlError::Failed(said) if said.contains("404"))
    }

    /// The server was reached and failed, or the connection broke: the same
    /// request can succeed a moment later. Not a download that ran into its
    /// time limit, which would take as long again, and not a name that
    /// cannot be resolved, which is what a machine without a network says.
    pub fn may_pass(&self) -> bool {
        let CurlError::Failed(said) = self else {
            return false;
        };
        let code = said.strip_prefix('(').and_then(|s| s.split_once(')'));
        match code.and_then(|(code, _)| code.parse::<u8>().ok()) {
            // --fail: the status is the last word.
            Some(22) => {
                let status = said.rsplit(' ').next().and_then(|s| s.parse::<u16>().ok());
                status.is_some_and(|s| matches!(s, 408 | 429 | 500..=599))
            }
            // Refused, cut short, the TLS handshake broken off, no answer,
            // not sent or not received, an HTTP/2 connection or stream ended.
            Some(7 | 16 | 18 | 35 | 52 | 55 | 56 | 92) => true,
            _ => false,
        }
    }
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

/// The body of `url` while it arrives, for one too large to keep.
pub fn stream(url: &str, limit: Limit) -> Result<Stream, CurlError> {
    Stream::of(command(url, None, limit))
}

/// The output of a download that runs. It ends with this.
pub struct Stream {
    out: std::process::ChildStdout,
    child: Arc<Mutex<Child>>,
    /// All of it was read.
    at_end: bool,
}

/// Ends a download from another thread; its [`Stream`] is then at its end.
#[derive(Clone)]
pub struct Ender(Arc<Mutex<Child>>);

impl Ender {
    pub fn end(&self) {
        let _ = self.0.lock().kill();
    }
}

impl Stream {
    /// The output of `cmd`.
    pub fn of(mut cmd: Command) -> Result<Stream, CurlError> {
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = cmd.spawn().map_err(not_started)?;
        let out = child
            .stdout
            .take()
            .ok_or_else(|| CurlError::Start(std::io::Error::other("its output cannot be read")))?;
        Ok(Stream {
            out,
            child: Arc::new(Mutex::new(child)),
            at_end: false,
        })
    }

    pub fn ender(&self) -> Ender {
        Ender(self.child.clone())
    }

    /// Whether the download was complete. One that was not read to its end
    /// is ended here, and the reader knows why it gave up.
    pub fn finish(self) -> Result<(), CurlError> {
        if !self.at_end {
            self.ender().end();
            let _ = self.child.lock().wait();
            return Ok(());
        }
        // Read without the lock, so that it can still be ended meanwhile.
        let err = self.child.lock().stderr.take();
        let mut said = Vec::new();
        if let Some(err) = err {
            let _ = err.take(64 << 10).read_to_end(&mut said);
        }
        let status = self.child.lock().wait().map_err(CurlError::Start)?;
        if status.success() {
            Ok(())
        } else {
            Err(failed(&said))
        }
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.out.read(buf)?;
        self.at_end |= n == 0 && !buf.is_empty();
        Ok(n)
    }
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
    let out = cmd.output().map_err(not_started)?;
    if !out.status.success() {
        return Err(failed(&out.stderr));
    }
    Ok(out.stdout)
}

fn not_started(e: std::io::Error) -> CurlError {
    match e.kind() {
        std::io::ErrorKind::NotFound => CurlError::NotInstalled,
        _ => CurlError::Start(e),
    }
}

fn failed(said: &[u8]) -> CurlError {
    let said = String::from_utf8_lossy(said);
    let said = said.trim().trim_start_matches("curl: ");
    CurlError::Failed(said.to_string())
}

/// [`get`] over plain HTTP, straight to a server of a test.
#[cfg(test)]
pub(crate) fn get_plain(url: &str) -> Result<Vec<u8>, CurlError> {
    let limit = Limit {
        bytes: 1 << 20,
        seconds: 20,
    };
    let https = command(url, None, limit);
    let mut cmd = Command::new(https.get_program());
    let plain = |a: &std::ffi::OsStr| {
        if a == "=https" {
            "=http".into()
        } else {
            a.to_owned()
        }
    };
    cmd.args(["--disable", "--noproxy", "*"])
        .args(https.get_args().skip(1).map(plain))
        .stdin(Stdio::null());
    run(cmd)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_can_pass_is_told_from_what_stays() {
        let may_pass = |said: &str| failed(format!("curl: {said}\n").as_bytes()).may_pass();
        for passes in [
            "(22) The requested URL returned error: 503",
            "(22) The requested URL returned error: 429",
            "(7) Failed to connect to a.test port 443: Couldn't connect to server",
            "(56) Recv failure: Connection reset by peer",
        ] {
            assert!(may_pass(passes), "{passes}");
        }
        for stays in [
            "(22) The requested URL returned error: 403",
            // Whoever asks knows whether the file is there.
            "(22) The requested URL returned error: 404",
            "(6) Could not resolve host: a.test",
            "(28) Operation timed out after 600000 milliseconds",
            "(63) Maximum file size exceeded",
            "",
        ] {
            assert!(!may_pass(stays), "{stays}");
        }
        assert!(!CurlError::NotInstalled.may_pass());
    }

    /// A stand-in for curl.
    #[cfg(unix)]
    fn shell(script: &str) -> Stream {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", script]);
        Stream::of(cmd).unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn a_stream_says_what_ended_it() {
        let mut body = String::new();
        let mut whole = shell("printf abc");
        whole.read_to_string(&mut body).unwrap();
        assert_eq!(body, "abc");
        assert!(whole.finish().is_ok());

        let mut missing = shell("echo 'curl: (22) returned error: 404' >&2; exit 22");
        assert_eq!(missing.read(&mut [0; 9]).unwrap(), 0);
        let e = missing.finish().unwrap_err();
        assert!(e.is_not_found());
        assert_eq!(e.to_string(), "(22) returned error: 404");
    }

    /// A download that stands still ends when it is told to, from another
    /// thread, and one that nobody reads on when it is finished with.
    #[cfg(unix)]
    #[test]
    fn a_stream_can_be_ended_while_it_waits() {
        let began = std::time::Instant::now();
        let mut stalled = shell("printf a; exec sleep 60");
        let ender = stalled.ender();
        assert_eq!(stalled.read(&mut [0; 1]).unwrap(), 1);
        std::thread::scope(|s| {
            s.spawn(|| ender.end());
            assert_eq!(stalled.read(&mut [0; 9]).unwrap(), 0);
        });
        assert!(stalled.finish().is_err());

        let mut left = shell("printf abc; exec sleep 60");
        assert_eq!(left.read(&mut [0; 1]).unwrap(), 1);
        assert!(left.finish().is_ok());
        assert!(began.elapsed().as_secs() < 30);
    }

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
