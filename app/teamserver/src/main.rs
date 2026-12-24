//! `webprobe-server`: the F-26 (#1317) team server (design D2), self-hosted.
//!
//!     webprobe-server serve --data-dir DIR [--listen 127.0.0.1:8722]
//!                           [--tls-cert CERT.pem --tls-key KEY.pem]
//!                           [--audit-max-records N]
//!         Serve /v1/team. Without TLS only a loopback bind is allowed
//!         (design §8); with --tls-cert and --tls-key the server speaks
//!         HTTPS and may bind any address. With --audit-max-records a
//!         project's live audit log moves to an archive file in the
//!         project directory once it holds more than N records (the
//!         default keeps everything in the live log).
//!
//!     webprobe-server audit verify PROJECT --data-dir DIR [--expect-head HASH]
//!         Walk the project's audit log, archives included, and check its
//!         hash chain. Prints the head hash; keep it somewhere the server's
//!         administrators cannot write and pass it back later as
//!         --expect-head. Exits 1 at the first broken link, or when the
//!         expected head is no longer in the log.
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
//!     webprobe-server project list --data-dir DIR
//!     webprobe-server project retire PROJECT --data-dir DIR
//!         Retiring takes a project out of service, and out of the count of
//!         projects a server holds. Its directory moves to DIR/retired;
//!         nothing is deleted.
//!
//!     webprobe-server member set PROJECT ACCOUNT viewer|annotator|admin --data-dir DIR
//!     webprobe-server member remove PROJECT ACCOUNT --data-dir DIR
//!     webprobe-server member list PROJECT --data-dir DIR
//!         Project membership. The uploader starts as a project's only
//!         admin; anyone else needs a role before their client can follow
//!         it. Each change is recorded in the project's audit log as made
//!         by "(operator)", and the last admin is never demoted or removed.
//!
//! Tokens are written to the operator's own stdout with explicit writes
//! rather than the print macros, and never through tracing: a tracing
//! target could forward them off the machine, and the workspace lint set
//! keeps diagnostic printing out of member crates.

use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use webprobe_teamserver::{ServerState, accounts, http, store};

fn main() {
    std::process::exit(run());
}

fn run() -> i32 {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("serve") => serve(&args[1..]),
        Some("account") => account(&args[1..]),
        Some("member") => member(&args[1..]),
        Some("project") => project(&args[1..]),
        Some("audit") => audit(&args[1..]),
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
        "  webprobe-server serve --data-dir DIR [--listen 127.0.0.1:8722] [--tls-cert CERT.pem --tls-key KEY.pem] [--audit-max-records N]"
    );
    let _ = writeln!(
        err,
        "  webprobe-server audit verify PROJECT --data-dir DIR [--expect-head HASH]"
    );
    let _ = writeln!(
        err,
        "  webprobe-server account add|revoke|rotate NAME --data-dir DIR"
    );
    let _ = writeln!(err, "  webprobe-server account list --data-dir DIR");
    let _ = writeln!(err, "  webprobe-server project list --data-dir DIR");
    let _ = writeln!(
        err,
        "  webprobe-server project retire PROJECT --data-dir DIR"
    );
    let _ = writeln!(
        err,
        "  webprobe-server member set PROJECT ACCOUNT viewer|annotator|admin --data-dir DIR"
    );
    let _ = writeln!(
        err,
        "  webprobe-server member remove|list PROJECT [ACCOUNT] --data-dir DIR"
    );
}

/// The name the audit log records for a change made at the server's
/// console rather than through the API.
const OPERATOR: &str = "(operator)";

/// `project list`: every project on the server, so the operator can find
/// the id to grant a member on. `project retire`: move one out of service.
fn project(args: &[String]) -> i32 {
    let cli = match parse(args) {
        Ok(cli) => cli,
        Err(e) => return fail(&e.to_string()),
    };
    let p = &cli.positional;
    match (p.first().map(String::as_str), p.len()) {
        (Some("list"), 1) => {
            let listed = store::all_projects(&cli.data_dir)
                .and_then(|list| Ok((list, store::unreadable_projects(&cli.data_dir)?)));
            match listed {
                Ok((list, unreadable)) => {
                    let mut out = std::io::stdout().lock();
                    for (id, created_by, created_at) in list {
                        let _ = writeln!(out, "{id}\t{created_by}\t{created_at}");
                    }
                    let mut err = std::io::stderr().lock();
                    for id in unreadable {
                        let _ = writeln!(
                            err,
                            "{id}: no project that can be read, but it counts towards the limit; `project retire` moves it away"
                        );
                    }
                    0
                }
                Err(e) => fail(&e.to_string()),
            }
        }
        (Some("retire"), 2) => match store::retire_project(&cli.data_dir, &p[1], OPERATOR) {
            Ok(place) => {
                let mut out = std::io::stdout().lock();
                let _ = writeln!(out, "{} moved to {}", p[1], place.display());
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

/// `audit verify PROJECT`: check the hash chain of a project's audit log.
/// Exit 0 when every link holds, 1 at the first broken one (or when the
/// head given with --expect-head is not in the log).
fn audit(args: &[String]) -> i32 {
    let cli = match parse(args) {
        Ok(cli) => cli,
        Err(e) => return fail(&e.to_string()),
    };
    if cli.listen.is_some()
        || cli.tls_cert.is_some()
        || cli.tls_key.is_some()
        || cli.audit_max_records.is_some()
    {
        return fail("audit verify takes only --data-dir and --expect-head");
    }
    let p = &cli.positional;
    if p.first().map(String::as_str) != Some("verify") || p.len() != 2 {
        usage();
        return 2;
    }
    let report = match store::verify_audit(&cli.data_dir, &p[1], cli.expect_head.as_deref()) {
        Ok(report) => report,
        Err(e) => return fail(&e.to_string()),
    };
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "project {}", p[1]);
    let _ = writeln!(out, "files: {}", report.files.join(", "));
    if let (Some(first), Some(last)) = (report.first_seq, report.last_seq) {
        let _ = writeln!(out, "records: {} (seq {first} to {last})", report.records);
    } else {
        let _ = writeln!(out, "records: 0");
    }
    if report.unchained > 0 {
        let _ = writeln!(
            out,
            "not covered: the first {} records were written before the hash chain existed",
            report.unchained
        );
    }
    if report.torn_tail {
        let _ = writeln!(
            out,
            "note: the log ends in a partial line (an append in flight or a crash); it is not a record"
        );
    }
    if let Some(broken) = &report.broken {
        let seq = broken
            .seq
            .map_or(String::new(), |seq| format!(" (seq {seq})"));
        let _ = writeln!(
            out,
            "BROKEN at {} line {}{seq}: {}",
            broken.file, broken.line, broken.reason
        );
        return 1;
    }
    let _ = writeln!(out, "chain: ok");
    if let Some(head) = &report.head {
        let _ = writeln!(out, "head: {head}");
    }
    if report.expected_head_found == Some(false) {
        let _ = writeln!(
            out,
            "BROKEN: the expected head is not in this log; records were removed or the log was rewritten"
        );
        return 1;
    }
    if report.expected_head_found == Some(true) {
        let _ = writeln!(out, "expected head: found");
    }
    0
}

/// `member set|remove|list`: who may read or annotate a project. The
/// project's uploader starts as its only admin; a second person on another
/// machine needs a role here before their client can follow it.
fn member(args: &[String]) -> i32 {
    let cli = match parse(args) {
        Ok(cli) => cli,
        Err(e) => return fail(&e.to_string()),
    };
    if cli.listen.is_some()
        || cli.tls_cert.is_some()
        || cli.tls_key.is_some()
        || cli.audit_max_records.is_some()
        || cli.expect_head.is_some()
    {
        return fail("member takes only --data-dir");
    }
    let p = &cli.positional;
    let mut out = std::io::stdout().lock();
    match (p.first().map(String::as_str), p.len()) {
        (Some("list"), 2) => match store::members(&cli.data_dir, &p[1]) {
            Ok(members) => {
                for (name, role) in members {
                    let _ = writeln!(out, "{name}\t{}", role.as_str());
                }
                0
            }
            Err(e) => fail(&e.to_string()),
        },
        (Some("set"), 4) => {
            let Some(role) = store::Role::parse(&p[3]) else {
                return fail("the role is viewer, annotator or admin");
            };
            let path = cli.data_dir.join(accounts::ACCOUNTS_FILE_NAME);
            let known = accounts::list(&path)
                .map(|list| list.iter().any(|a| a.name == p[2] && !a.revoked))
                .unwrap_or(false);
            if !known {
                return fail(&format!(
                    "no active account {}; add it with `webprobe-server account add {} --data-dir DIR`",
                    p[2], p[2]
                ));
            }
            match store::change_member(&cli.data_dir, &p[1], OPERATOR, &p[2], Some(role)) {
                Ok(()) => {
                    let _ = writeln!(out, "{} is {} on {}", p[2], role.as_str(), p[1]);
                    0
                }
                Err(e) => fail(&e.to_string()),
            }
        }
        (Some("remove"), 3) => {
            match store::change_member(&cli.data_dir, &p[1], OPERATOR, &p[2], None) {
                Ok(()) => {
                    let _ = writeln!(out, "{} removed from {}", p[2], p[1]);
                    0
                }
                Err(e) => fail(&e.to_string()),
            }
        }
        _ => {
            usage();
            2
        }
    }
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
    audit_max_records: Option<String>,
    expect_head: Option<String>,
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
    let mut audit_max_records = None;
    let mut expect_head = None;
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
            "--audit-max-records" | "--expect-head" => {
                let value = it
                    .next()
                    .ok_or_else(|| CliError::Usage(format!("{arg} needs a value")))?
                    .to_string();
                if arg == "--audit-max-records" {
                    audit_max_records = Some(value);
                } else {
                    expect_head = Some(value);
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
        audit_max_records,
        expect_head,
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
    if cli.expect_head.is_some() {
        return fail("--expect-head belongs to audit verify");
    }
    let audit_max_records = match cli.audit_max_records.as_deref().map(str::parse::<u64>) {
        None => None,
        Some(Ok(n)) if n >= store::MIN_AUDIT_MAX_RECORDS => Some(n),
        Some(_) => {
            return fail(&format!(
                "--audit-max-records needs a whole number, {} or more",
                store::MIN_AUDIT_MAX_RECORDS
            ));
        }
    };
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
        audit_max_records,
        "webprobe-server serving /v1/team"
    );
    let state = Arc::new(ServerState::new(cli.data_dir).with_audit_max_records(audit_max_records));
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
    if cli.listen.is_some() || cli.audit_max_records.is_some() || cli.expect_head.is_some() {
        return fail("account takes only --data-dir");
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
