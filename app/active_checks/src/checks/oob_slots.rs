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
            && active_checks::xml_oob_applies(&ip.kind, &ip.decoded_value())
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
    out.extend(xxe_collaborator::slots(points, config));
    for (i, ip) in points.iter().enumerate() {
        out.extend(xxe_in_value::slots(i, ip, config));
    }
    // Collaborator everywhere (burp.Zc7h), host-level: one id per slot.
    if config.check_enabled("active.collaborator-everywhere") {
        out.extend(EVERYWHERE_SLOTS.iter().map(|s| format!("#host:ce:{s}")));
    }
    // #2223, last: a short pool starves these before any older check.
    for (i, ip) in points.iter().enumerate() {
        // A parameter's name is left to the in-band probes.
        if matches!(ip.kind, IpKind::ParamName(_)) {
            continue;
        }
        if check_applies(&SqlErrorInjection, ip, config) {
            out.extend(sql_collaborator::slots(i, &ip.decoded_value()));
        }
        // A Fast audit leaves the seven template engines out.
        if speed != ScanSpeed::Fast && check_applies(&TemplateInjection, ip, config) {
            out.extend(template_collaborator::slots(i));
        }
        if check_applies(&SsiInjection, ip, config) {
            out.push(format!("#{i}:{}", template_collaborator::SSI_SLOT));
        }
        if config.check_enabled("active.xss-stored") && check_applies(&ReflectedXss, ip, config) {
            out.push(format!("#{i}:{}", callout::SCRIPT_SLOT));
        }
    }
    out
}

/// The slots of the request-level extra checks.
pub(super) fn extra_slots(req_raw: &[u8], config: &crate::scan_config::ScanConfig) -> Vec<String> {
    // WebProbe extras: ids only when they are going to run, and last, so a
    // short pool starves them before any other check.
    let mut out = jwt_kid::slots(req_raw, config);
    out.extend(super::upload_checks::slots(req_raw, config));
    if config.check_enabled(LOG4SHELL_ID) && config.issue_allowed(LOG4SHELL_ISSUE, true) {
        out.extend(log4shell_slots(req_raw));
    }
    out
}
