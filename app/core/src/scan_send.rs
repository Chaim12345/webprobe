//! Sending one scan request, and resolving a link against the scanned
//! origin. Used by the scanner's checks and by the crawler, so it lives
//! outside both.

use crate::net::{self, Shared};
use std::sync::Arc;
#[cfg(test)]
use std::sync::atomic::Ordering;

/// One request to the scan target, plain or TLS.
pub fn send_one(
    shared: &Arc<Shared>,
    https: bool,
    host: &str,
    port: u16,
    raw: &[u8],
) -> Option<Vec<u8>> {
    #[cfg(test)]
    if let Some(context) = crate::scan_lifecycle::captured() {
        // Check the inherited owner before entering legacy pause machinery.
        // Never allow a reset shared stop flag to revive a retired owner.
        loop {
            if context.validate(shared).is_err() {
                return None;
            }
            let wait = match &context {
                crate::scan_lifecycle::ExecutionContext::Budgeted(p) => {
                    match p.ledger().remaining(std::time::Duration::from_millis(10)) {
                        Ok(wait) => wait,
                        Err(_) => return None,
                    }
                }
                crate::scan_lifecycle::ExecutionContext::Legacy(_) => {
                    std::time::Duration::from_millis(10)
                }
            };
            if shared.scan.stop.load(Ordering::SeqCst) {
                return None;
            }
            if !shared.scan.paused.load(Ordering::SeqCst) {
                break;
            }
            std::thread::sleep(wait);
        }
    } else {
        crate::tasks::wait_while_paused(shared);
    }
    #[cfg(not(test))]
    crate::tasks::wait_while_paused(shared);
    let up = if https {
        net::send_tls_raw(shared, host, port, raw)
    } else {
        net::send_raw(shared, host, port, raw)
    };
    up.resp
}

/// The origin-form path of `url` when it points at the scanned origin:
/// absolute same-origin URLs, root-relative paths, and paths relative to
/// the directory of `base_path`. Other origins give None (no traffic leaves
/// the audited host).
pub fn same_origin_path(
    url: &str,
    https: bool,
    host_header: &str,
    base_path: &str,
) -> Option<String> {
    let url = url.trim();
    if url.is_empty() || url.starts_with('#') {
        return None;
    }
    let scheme = if https { "https" } else { "http" };
    if let Some(rest) = url.strip_prefix("//").or_else(|| {
        url.split_once("://")
            .filter(|(s, _)| s.eq_ignore_ascii_case(scheme))
            .map(|(_, r)| r)
    }) {
        let (authority, path) = rest
            .find('/')
            .map(|i| (&rest[..i], &rest[i..]))
            .unwrap_or((rest, "/"));
        return authority
            .eq_ignore_ascii_case(host_header)
            .then(|| path.to_string());
    }
    if url.contains("://")
        || url.to_ascii_lowercase().starts_with("javascript:")
        || url.to_ascii_lowercase().starts_with("data:")
    {
        return None;
    }
    if url.starts_with('/') {
        return Some(url.to_string());
    }
    let base = base_path.split('?').next().unwrap_or("/");
    let dir = &base[..base.rfind('/').map(|i| i + 1).unwrap_or(0)];
    Some(format!("{}{url}", if dir.is_empty() { "/" } else { dir }))
}
