//! CLI: `nss-trust <db-dir> <ca.pem> [nickname] [trust]`
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        eprintln!("usage: nss-trust <db-dir> <ca.pem> [nickname] [trust]");
        return ExitCode::from(2);
    }
    let db = &args[1];
    let pem_path = &args[2];
    let nickname = args
        .get(3)
        .map(String::as_str)
        .unwrap_or("WebProbe Local CA");
    let trust = args.get(4).map(String::as_str).unwrap_or("C,,");
    let pem = match std::fs::read(pem_path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("read {pem_path}: {e}");
            return ExitCode::FAILURE;
        }
    };
    match nss_trust::add_ca_to_nss(db, &pem, nickname, trust) {
        Ok(()) => {
            println!("added trusted CA '{nickname}' ({trust}) to {db}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
