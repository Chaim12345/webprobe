// Which Collaborator payloads the checks of a request will use.

use super::*;

/// The slots at audit speed `speed`: at Fast, OS command injection runs only
/// its combined payload (burp.Zc99), so only that slot gets an id.
/// The points are the scan's own ([`audit_points`] under the same
/// configuration), so slot `#k` names the scan's point `k`; a point only
/// gets the slots of the checks that will run on it ([`crate::scan::check_applies`]).
pub(super) fn slots_for(
    points: &[InsertionPoint],
    config: &crate::scan_config::ScanConfig,
    speed: ScanSpeed,
) -> Vec<String> {
    let mut out = Vec::new();
    for (i, ip) in points.iter().enumerate() {
        if check_applies(&ExternalInteraction, ip, config) {
            for k in 0..ext_variants(ip, speed).len() {
                out.push(format!("#{i}:{}", ext_slot(k)));
            }
        }
        if check_applies(&JwtAttacks, ip, config) {
            out.push(format!("#{i}:jku"));
            out.push(format!("#{i}:x5u"));
        }
        if check_applies(&XmlInjectionOob, ip, config)
            && active_checks::xml_oob_applies(&ip.kind, &ip.value)
        {
            out.push(format!("#{i}:xsd"));
            out.push(format!("#{i}:xi"));
        }
        // PHP code injection, Collaborator half (burp.Zxvv.ZQ).
        if check_applies(&PhpCodeInjection, ip, config) {
            out.push(format!("#{i}:php"));
        }
        // OS command injection (burp.Zc99): one id per nslookup payload.
        if check_applies(&OsCommandInjection, ip, config) {
            let first = if speed == ScanSpeed::Fast { 3 } else { 0 };
            for k in first..4 {
                out.push(format!("#{i}:cmd{k}"));
            }
        }
    }
    // Collaborator everywhere (burp.Zc7h), host-level: one id per slot.
    if config.check_enabled("active.collaborator-everywhere") {
        out.extend(
            EVERYWHERE_SLOTS
                .iter()
                .map(|s| format!("#host:ce:{s}")),
        );
    }
    out
}

/// The slots of the request-level extra checks.
pub(super) fn extra_slots(
    req_raw: &[u8],
    config: &crate::scan_config::ScanConfig,
) -> Vec<String> {
    // Log4Shell, a WebProbe extra: ids only when it is going to run, and
    // last, so a short pool starves it before any other check.
    if config.check_enabled(LOG4SHELL_ID) && config.issue_allowed(LOG4SHELL_ISSUE, true) {
        log4shell_slots(req_raw)
    } else {
        Vec::new()
    }
}
