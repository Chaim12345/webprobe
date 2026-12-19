//! `webprobe-server`: the F-26 (#1317) team server (design D2), self-hosted.
//!
//!     webprobe-server serve --data-dir DIR [--listen 127.0.0.1:8722]
//!                           [--tls-cert CERT.pem --tls-key KEY.pem]
//!         Serve /v1/team. Without TLS only a loopback bind is allowed
//!         (design §8); with --tls-cert and --tls-key the server speaks
//!         HTTPS and may bind any address.
//!
//!     webprobe-server account add NAME --data-dir DIR
//!     webprobe-server account revoke NAME --data-dir DIR
//!     webprobe-server account rotate NAME --data-dir DIR
//!     webprobe-server account list --data-dir DIR
//!         Admin CLI (design §8: accounts are created by the admin CLI;
//!         there is no self-registration). add and rotate print the
//!         generated token once; only its SHA-256 hash is stored. A running
//!         server picks account changes up without a restart (R7).
//!
//! Tokens are written to the operator's own stdout with explicit writes
//! rather than the print macros, and never through tracing: a tracing
//! target could forward them off the machine, and the workspace lint set
//! keeps diagnostic printing out of member crates.

use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use webprobe_teamserver::{ServerState, accounts, http};

fn main() {
    std::process::exit(run());
}

fn run() -> i32 {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("serve") => serve(&args[1..]),
        Some("account") => account(&args[1..]),
        _ => {
            usage();
            2
        }
    }
}

fn usage() {
    let mut err = std::io::stderr().lock();
    let _ = writeln!(err, "usage:");
    let _ = writeln!(
        err,
        "  webprobe-server serve --data-dir DIR [--listen 127.0.0.1:8722] [--tls-cert CERT.pem --tls-key KEY.pem]"
    );
    let _ = writeln!(
        err,
        "  webprobe-server account add|revoke|rotate NAME --data-dir DIR"
    );
    let _ = writeln!(err, "  webprobe-server account list --data-dir DIR");
}

fn fail(message: &str) -> i32 {
    let mut err = std::io::stderr().lock();
    let _ = writeln!(err, "webprobe-server: {message}");
    1
}

/// Pull `--data-dir DIR` (required) and an optional named value out of the
/// hand-rolled arguments (no argument-parser dependency in the workspace).
struct Cli {
    data_dir: PathBuf,
    listen: Option<String>,
    tls_cert: Option<String>,
    tls_key: Option<String>,
    positional: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
enum CliError {
    #[error("{0}")]
    Usage(String),
}

fn parse(args: &[String]) -> Result<Cli, CliError> {
    let mut data_dir = None;
    let mut listen = None;
    let mut tls_cert = None;
    let mut tls_key = None;
    let mut positional = Vec::new();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--data-dir" => {
                data_dir = Some(
                    it.next()
                        .ok_or_else(|| CliError::Usage("--data-dir needs a value".to_string()))?,
                )
            }
            "--listen" => {
                listen = Some(
                    it.next()
                        .ok_or_else(|| CliError::Usage("--listen needs a value".to_string()))?
                        .to_string(),
                )
            }
            "--tls-cert" | "--tls-key" => {
                let value = it
                    .next()
                    .ok_or_else(|| CliError::Usage(format!("{arg} needs a value")))?
                    .to_string();
                if arg == "--tls-cert" {
                    tls_cert = Some(value);
                } else {
                    tls_key = Some(value);
                }
            }
            other if other.starts_with("--") => {
                return Err(CliError::Usage(format!("unknown option {other}")));
            }
            other => positional.push(other.to_string()),
        }
    }
    let data_dir =
        data_dir.ok_or_else(|| CliError::Usage("--data-dir DIR is required".to_string()))?;
    Ok(Cli {
        data_dir: PathBuf::from(data_dir),
        listen,
        tls_cert,
        tls_key,
        positional,
    })
}

fn serve(args: &[String]) -> i32 {
    let cli = match parse(args) {
        Ok(cli) => cli,
        Err(e) => return fail(&e.to_string()),
    };
    if !cli.positional.is_empty() {
        return fail("serve takes no positional arguments");
    }
    let address: std::net::SocketAddr = match cli
        .listen
        .as_deref()
        .unwrap_or(http::DEFAULT_LISTEN)
        .parse()
    {
        Ok(address) => address,
        Err(e) => return fail(&format!("--listen: {e}")),
    };
    let tls = match (&cli.tls_cert, &cli.tls_key) {
        (None, None) => None,
        (Some(cert), Some(key)) => {
            let read = |p: &str| std::fs::read_to_string(p).map_err(|e| format!("{p}: {e}"));
            let pems = read(cert).and_then(|c| read(key).map(|k| (c, k)));
            match pems.and_then(|(c, k)| {
                webprobe_support::tls::server_config_from_pem(&c, &k).map_err(|e| e.to_string())
            }) {
                Ok(config) => Some(config),
                Err(e) => return fail(&format!("TLS: {e}")),
            }
        }
        _ => return fail("--tls-cert and --tls-key go together"),
    };
    let bound_listener = if tls.is_some() {
        http::bind_tls(address, &cli.data_dir)
    } else {
        http::bind(address, &cli.data_dir)
    };
    let listener = match bound_listener {
        Ok(listener) => listener,
        Err(e) => return fail(&e.to_string()),
    };
    let bound = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| address.to_string());
    tracing_subscriber::fmt::init();
    tracing::info!(
        %bound,
        data_dir = %cli.data_dir.display(),
        tls = tls.is_some(),
        "webprobe-server serving /v1/team"
    );
    let state = Arc::new(ServerState::new(cli.data_dir));
    match tls {
        Some(config) => http::accept_loop_tls(listener, state, config),
        None => http::accept_loop(listener, state),
    }
    0
}

fn account(args: &[String]) -> i32 {
    let cli = match parse(args) {
        Ok(cli) => cli,
        Err(e) => return fail(&e.to_string()),
    };
    if cli.listen.is_some() {
        return fail("account takes no --listen");
    }
    let path = cli.data_dir.join(accounts::ACCOUNTS_FILE_NAME);
    let mut out = std::io::stdout().lock();
    match cli.positional.first().map(String::as_str) {
        Some("add") | Some("rotate") => {
            let Some(name) = cli.positional.get(1) else {
                return fail("account add|rotate needs a NAME");
            };
            let result = if cli.positional[0] == "add" {
                accounts::add(&path, name)
            } else {
                accounts::rotate(&path, name)
            };
            match result {
                Ok(token) => {
                    let _ = writeln!(
                        out,
                        "account {name} token (shown once, stored only as a hash):"
                    );
                    let _ = writeln!(out, "{token}");
                    0
                }
                Err(e) => fail(&e.to_string()),
            }
        }
        Some("revoke") => {
            let Some(name) = cli.positional.get(1) else {
                return fail("account revoke needs a NAME");
            };
            match accounts::revoke(&path, name) {
                Ok(()) => {
                    let _ = writeln!(out, "account {name} revoked");
                    0
                }
                Err(e) => fail(&e.to_string()),
            }
        }
        Some("list") => match accounts::list(&path) {
            Ok(list) => {
                for a in list {
                    let state = if a.revoked { "revoked" } else { "active" };
                    let _ = writeln!(out, "{}\t{state}", a.name);
                }
                0
            }
            Err(e) => fail(&e.to_string()),
        },
        _ => {
            usage();
            2
        }
    }
}
