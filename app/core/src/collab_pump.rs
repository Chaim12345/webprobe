//! AR-02: the Collaborator duties a front end without a frame loop needs.
//!
//! The desktop app stocks `Shared::oob` and matches interactions on its own
//! background worker (see `collab_runtime` in the desktop crate), so a window
//! that is not repainting still serves scans. `webprobe-headless` (and
//! anything else that runs the engine without that UI worker) uses this one
//! instead: it registers with an interactsh server, stocks `Shared::oob`
//! while a scan asks for payloads, polls for interactions and raises the
//! issues they prove.
use crate::collaborator::CollaboratorState;
use crate::net::Shared;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Why the worker could not start.
#[derive(Debug, thiserror::Error)]
pub enum PumpError {
    /// The server setting is not usable.
    #[error(transparent)]
    Server(#[from] crate::interactsh::RegisterError),
    /// Registration with the server failed.
    #[error("{0}")]
    Register(crate::interactsh::RegisterError),
    /// The project says "Don't use Burp Collaborator".
    #[error("the project's Collaborator setting is \"Don't use Burp Collaborator\"")]
    Disabled,
}

/// A running worker. Dropping it ends the worker at once; [`Pump::finish`]
/// lets it keep polling for late interactions first.
pub struct Pump {
    until: std::sync::mpsc::Sender<Instant>,
    worker: std::thread::JoinHandle<()>,
    shared: Arc<Shared>,
    /// The domain payloads are made under.
    pub domain: String,
    /// Ids saved in the project that wait for calls again.
    pub waiting: usize,
    /// Why a saved session could not be asked.
    pub errors: Vec<String>,
}

/// Register with `server` and start the worker. While it runs the engine
/// has a payload supplier, so a scan waits for the pool instead of
/// skipping its out-of-band checks.
pub fn start(shared: &Arc<Shared>, server: &str) -> Result<Pump, PumpError> {
    start_with_token(shared, server, "")
}

/// [`start`] for a server that wants an auth token (empty means none).
pub fn start_with_token(
    shared: &Arc<Shared>,
    server: &str,
    token: &str,
) -> Result<Pump, PumpError> {
    start_configured(shared, server, token, Timing::default())
}

/// A project's Collaborator poll interval and interaction retention, so a
/// headless run polls and keeps interactions as the desktop app does with
/// the same project. `None` keeps the default.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Timing {
    pub poll_secs: Option<u64>,
    pub retention_secs: Option<u64>,
    /// The run saves a project: a session with ids still waiting then stays
    /// at the server.
    pub keep: bool,
}

/// [`start_with_token`] with the project's [`Timing`].
pub fn start_configured(
    shared: &Arc<Shared>,
    server: &str,
    token: &str,
    timing: Timing,
) -> Result<Pump, PumpError> {
    crate::interactsh::parse_server(server)?;
    // #887: refuse a token with a control character before it is stored,
    // not only before it is sent.
    crate::interactsh::check_token(token.trim()).map_err(PumpError::Register)?;
    let settings = crate::tool_settings::get(shared);
    if settings.collaborator_off {
        return Err(PumpError::Disabled);
    }
    let control = settings.collaborator_control();
    let (host, _) = control.address(server)?;
    let route = shared.upstream_for(&host);
    let mut state = CollaboratorState::new();
    state.remote_token = token.to_string();
    state.control = control;
    if let Some(secs) = timing.poll_secs {
        state.set_poll_secs(secs);
    }
    if let Some(secs) = timing.retention_secs {
        state.set_retention_secs(secs);
    }
    let domain = state
        .start_remote(server, &route)
        .map_err(PumpError::Register)?;
    let (waiting, mut errors) = shared.oob.keep_callbacks(&mut state);
    errors.extend(state.collect_resumed());
    let current = state.saved_session().map(|s| s.correlation_id);
    let (until_tx, until_rx) = std::sync::mpsc::channel::<Instant>();
    shared.oob.set_supplier(true);
    // An interactsh server receives mail for its payload domains.
    shared.oob.set_mail(true);
    let engine = shared.clone();
    let worker = crate::util::spawn_contained("collaborator-pump", move || {
        let mut until: Option<Instant> = None;
        let mut last_poll = Instant::now();
        loop {
            match until_rx.recv_timeout(Duration::from_millis(100)) {
                Ok(deadline) => until = Some(deadline),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            }
            if engine.oob.is_wanted() {
                engine.oob.refill(200, 500, || {
                    let p = state.generate_payload();
                    (p.token, p.dns_name)
                });
            }
            // Interactions arrive after the request that caused them.
            if until.is_some() && last_poll.elapsed() >= Duration::from_secs(1) {
                state.poll_now();
                last_poll = Instant::now();
            }
            crate::scan::match_new_interactions(&engine, &state);
            if until.is_some_and(|deadline| Instant::now() >= deadline) {
                break;
            }
        }
        let still = current
            .as_deref()
            .is_some_and(|cid| engine.oob.waits_for(cid));
        state.keep_session(timing.keep && still);
    });
    Ok(Pump {
        until: until_tx,
        worker,
        shared: shared.clone(),
        domain,
        waiting,
        errors,
    })
}

impl Pump {
    /// Keep polling for `wait`, match what arrives, then stop. Call it when
    /// the traffic is done and before the issues are listed or saved.
    pub fn finish(self, wait: Duration) {
        let _ = self.until.send(Instant::now() + wait);
        let _ = self.worker.join();
        self.shared.oob.set_supplier(false);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #887: a token with a control character is refused before it is
    /// stored or sent.
    /// "Don't use Burp Collaborator" wins over a server named on the command
    /// line: nothing is registered and no scan waits for payloads.
    #[test]
    fn a_project_that_does_not_use_the_collaborator_starts_no_pump() {
        let shared = Shared::in_memory();
        crate::tool_settings::set(
            &shared,
            crate::tool_settings::ToolSettings {
                collaborator_off: true,
                ..Default::default()
            },
        );
        assert!(matches!(
            start(&shared, "127.0.0.1:1"),
            Err(PumpError::Disabled)
        ));
    }

    #[test]
    fn a_token_with_a_control_character_is_refused_before_it_is_stored() {
        let shared = Shared::new();
        match start_with_token(&shared, "127.0.0.1:1", "t\r\nX-Evil: 1") {
            Err(PumpError::Register(crate::interactsh::RegisterError::BadToken(_))) => {}
            Err(other) => panic!("wrong error: {other}"),
            Ok(_) => panic!("a bad token started the pump"),
        }
    }

    #[test]
    fn a_bad_or_unreachable_server_is_an_error_and_leaves_no_supplier() {
        let shared = Shared::new();
        assert!(matches!(
            start(&shared, "not a host/with path"),
            Err(PumpError::Server(_))
        ));
        // Nothing listens on port 1: registration fails, typed as such.
        assert!(matches!(
            start(&shared, "127.0.0.1:1"),
            Err(PumpError::Register(_))
        ));
        // With no worker the engine must not claim a supplier, or a scan
        // would wait for payloads that never come.
        let _wanted = shared.oob.want();
        let t0 = Instant::now();
        assert!(shared.oob.take(1, Duration::from_secs(2)).is_empty());
        assert!(t0.elapsed() < Duration::from_millis(500));
    }
}
