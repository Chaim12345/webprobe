//! Where the scripts of an API scan may send, and how their requests go out.

use super::scripts::{Answer, GuardedPort, Outgoing, ScriptErr, ScriptHosts, ScriptPort};
use super::{ApiWorkspace, Operation, Vars, enabled, resolve};
use crate::net::{SendContext, SendTarget, Shared, send_to, tool_scope};
use webprobe_support::util;

/// The hosts of the operations left in, and those the workspace allows.
pub(super) fn script_hosts(
    shared: &Shared,
    ops: &[Operation],
    ws: &ApiWorkspace,
    vars: &Vars,
) -> ScriptHosts {
    let own = enabled(ops, ws).filter_map(|op| {
        let authority = util::get_header(&util::parse_http(&op.raw).headers, "host")?;
        let default = if op.https { 443 } else { 80 };
        Some(crate::net::split_h_p(&resolve(&authority, vars), default).0)
    });
    let by_scope = !ws.only_script_hosts && shared.scope.lock().has_includes();
    ScriptHosts::new(by_scope, own.chain(ws.script_hosts.iter().cloned()))
}

/// Run `work` with a port that sends as `tool`, held to `hosts` and to the
/// project's scope.
pub(super) fn with_port<T>(
    shared: &Shared,
    hosts: &ScriptHosts,
    tool: &'static str,
    work: impl FnOnce(&mut dyn ScriptPort) -> T,
) -> T {
    let refuse = |o: &Outgoing| {
        (!shared.scope.lock().in_scope_or_unscoped(&o.url())).then(|| "out of scope".to_string())
    };
    let wire = |o: &Outgoing| {
        let _tool = tool_scope(tool);
        let started = std::time::Instant::now();
        let up = send_to(
            shared,
            &SendContext::capture(),
            SendTarget::new(&o.host, o.port, o.https),
            &o.raw,
            None,
        );
        match up.resp.filter(|r| !r.is_empty()) {
            Some(raw) => Ok(Answer {
                raw: raw.into(),
                time_ms: u64::try_from(started.elapsed().as_millis()).ok(),
            }),
            None => Err(ScriptErr(
                up.error.unwrap_or_else(|| "no response".to_string()),
            )),
        }
    };
    work(&mut GuardedPort::new(hosts, &refuse, &wire))
}
