//! Open a Burp project file and say how long it took and what was read:
//!
//! `cargo run --release -p webprobe-engine-base --example burp_open -- FILE.burp [OUT.wpdb]`
//!
//! With `OUT.wpdb` the converted project is also saved as a WebProbe
//! database project and read back, to compare the sizes. Only counts,
//! sizes and times are printed: no host, URL or message content, so the
//! output of a run on an engagement's file can be shared.

use std::path::Path;
use std::time::Instant;
use webprobe_engine_base::{burp_project, project};

fn mb(bytes: u64) -> f64 {
    bytes as f64 / (1 << 20) as f64
}

/// The most memory this process has held, where the system says.
fn peak_rss_mb() -> Option<f64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|l| l.starts_with("VmHWM:"))?;
    let kb: f64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kb / 1024.0)
}

fn main() {
    let mut args = std::env::args().skip(1);
    let Some(file) = args.next() else {
        eprintln!("usage: burp_open FILE.burp [OUT.wpdb]");
        std::process::exit(2);
    };
    let out = args.next();
    let path = Path::new(&file);
    let size = std::fs::metadata(path).map_or(0, |m| m.len());
    let started = Instant::now();
    let burp = match burp_project::read(path) {
        Ok(burp) => burp,
        Err(e) => {
            // The error names the path the caller gave and nothing from the file.
            eprintln!("{e}");
            std::process::exit(1);
        }
    };
    println!(
        "file {:.1} MB, schema {}: read in {:.2?}",
        mb(size),
        burp.report.schema_version,
        started.elapsed()
    );
    println!(
        "  {} history, {} site map ({} links), {} Repeater, {} issues, {} scope rules, {} Organizer, {} WebSocket",
        burp.history.len(),
        burp.site_map.len(),
        burp.site_links.len(),
        burp.repeater.len(),
        burp.issues.len(),
        burp.scope.len(),
        burp.organizer.len(),
        burp.websockets.len()
    );
    println!(
        "  {} records, {} messages holding {:.1} MB",
        burp.report.records_read,
        burp.report.messages_read,
        mb(burp.report.bytes_of_messages)
    );
    for (what, n) in &burp.report.skipped {
        println!("  skipped: {what} ({n})");
    }
    let converting = Instant::now();
    let (data, summary) = burp_project::into_project(burp);
    println!(
        "converted in {:.2?}: {} history, {} site map, {} notes",
        converting.elapsed(),
        summary.history,
        summary.site_map,
        summary.notes.len()
    );
    if let Some(out) = out {
        let out = Path::new(&out);
        let saving = Instant::now();
        if let Err(e) = project::save(out, &data) {
            eprintln!("save: {e}");
            std::process::exit(1);
        }
        let saved = saving.elapsed();
        let written = std::fs::metadata(out).map_or(0, |m| m.len());
        let loading = Instant::now();
        let back = match project::load(out) {
            Ok(back) => back,
            Err(e) => {
                eprintln!("load: {e}");
                std::process::exit(1);
            }
        };
        println!(
            "saved as a database project in {saved:.2?}: {:.1} MB ({:.0}% of the Burp file); loaded back in {:.2?} with {} history",
            mb(written),
            100.0 * written as f64 / size.max(1) as f64,
            loading.elapsed(),
            back.history.len()
        );
    }
    println!("total {:.2?}", started.elapsed());
    if let Some(peak) = peak_rss_mb() {
        println!("peak memory {peak:.0} MB");
    }
}
