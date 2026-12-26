//! Collaborator sessions and the ids still waiting on them, as a project keeps
//! them, so that a later run collects the calls that came after the scan ended.
//!
//! A kept session is only ever polled. New payloads are made with a session of
//! the run's own, so whoever else holds the project file learns nothing about
//! a later scan.

use std::sync::atomic::Ordering;

use super::{OobState, Pending};
use crate::collaborator::CollaboratorState;
pub use crate::interactsh::SavedSession;
use webprobe_support::issues::ScanIssue;

/// An id a check embedded that nothing has proved yet.
#[derive(Clone)]
pub struct Waiting {
    pub id: String,
    pub kind: Option<String>,
    pub delivery: String,
    pub issue: ScanIssue,
}

/// One session of a project.
#[derive(Clone)]
pub struct Kept {
    pub session: SavedSession,
    pub waiting: Vec<Waiting>,
    /// The "id|kind" pairs already reported.
    pub reported: Vec<String>,
}

/// A kept session in this run.
pub(super) struct Slot {
    kept: Kept,
    /// Its ids are among the pending ones.
    live: bool,
}

/// A session older than this is dropped: servers forget them.
const KEPT_FOR: u64 = 30 * 24 * 3600;
/// Ids saved, the newest of them: about 1 KB each in the project.
const MAX_WAITING: usize = 5000;
/// Sessions saved, the newest of them: each is polled on its own.
const MAX_SESSIONS: usize = 10;

/// The proofs a check can ask for.
const PROOFS: [&str; 4] = ["SMTP", "CNAME", "DNS", "HTTP"];

impl OobState {
    /// The sessions a project saved. Nothing is asked for until a run uses
    /// their server ([`OobState::take_up`]).
    pub fn load_kept(&self, kept: Vec<Kept>) {
        *self.kept.lock() = kept
            .into_iter()
            .map(|kept| Slot { kept, live: false })
            .collect();
    }

    /// The kept sessions registered with the server setting `server`.
    pub fn kept_sessions(&self, server: &str) -> Vec<SavedSession> {
        let server = server.trim();
        (self.kept.lock().iter())
            .map(|slot| &slot.kept.session)
            .filter(|s| s.server.eq_ignore_ascii_case(server))
            .cloned()
            .collect()
    }

    /// The session `cid` is being polled: its ids can be proved again. Returns
    /// how many were not waiting before.
    pub fn take_up(&self, cid: &str) -> usize {
        let mut slots = self.kept.lock();
        let Some(slot) =
            (slots.iter_mut()).find(|slot| !slot.live && slot.kept.session.correlation_id == cid)
        else {
            return 0;
        };
        slot.live = true;
        let waiting = std::mem::take(&mut slot.kept.waiting);
        let n = waiting.len();
        self.reported
            .lock()
            .extend(std::mem::take(&mut slot.kept.reported));
        let restored = waiting.into_iter().filter_map(|w| {
            // A proof this build does not know would otherwise be taken for
            // "any call".
            let kind = match w.kind {
                Some(k) => Some(*PROOFS.iter().find(|p| **p == k)?),
                None => None,
            };
            Some(Pending {
                id: w.id,
                kind,
                issue: w.issue,
                delivery: w.delivery,
                owner: None,
            })
        });
        self.pending.lock().extend(restored);
        self.registered.fetch_add(1, Ordering::SeqCst);
        n
    }

    /// Take up the sessions kept for the server `state` has registered with,
    /// and keep that registration too. Returns how many ids wait again, and
    /// why a session could not be taken up.
    pub fn keep_callbacks(&self, state: &mut CollaboratorState) -> (usize, Vec<String>) {
        let (mut waiting, mut errors) = (0, Vec::new());
        let Some(current) = state.saved_session() else {
            return (waiting, errors);
        };
        for saved in self.kept_sessions(&current.server) {
            if saved.correlation_id == current.correlation_id {
                continue;
            }
            match state.resume(&saved) {
                Ok(()) => waiting += self.take_up(&saved.correlation_id),
                Err(e) => errors.push(e.to_string()),
            }
        }
        self.keep(current);
        (waiting, errors)
    }

    /// A session this run registered: ids made with it are kept with it.
    pub fn keep(&self, session: SavedSession) {
        let mut slots = self.kept.lock();
        if (slots.iter()).all(|s| s.kept.session.correlation_id != session.correlation_id) {
            slots.push(Slot {
                kept: Kept {
                    session,
                    waiting: Vec::new(),
                    reported: Vec::new(),
                },
                live: true,
            });
        }
    }

    /// Whether an id of the session `cid` is still waiting.
    pub fn waits_for(&self, cid: &str) -> bool {
        (self.pending.lock().iter()).any(|p| p.id.starts_with(cid))
    }

    /// What a project saves at `now`: each session that something waits on.
    pub fn export_kept(&self, now: u64) -> Vec<Kept> {
        let slots = self.kept.lock();
        let pending = self.pending.lock();
        let reported = self.reported.lock();
        let mut room = MAX_WAITING;
        let mut out: Vec<Kept> = (slots.iter().rev())
            .filter(|s| s.kept.session.created.saturating_add(KEPT_FOR) > now)
            .map(|slot| {
                if !slot.live {
                    room = room.saturating_sub(slot.kept.waiting.len());
                    return slot.kept.clone();
                }
                let cid = slot.kept.session.correlation_id.as_str();
                let mut waiting: Vec<Waiting> = (pending.iter().rev())
                    .filter(|p| p.id.starts_with(cid))
                    .take(room)
                    .map(|p| {
                        let mut issue = p.issue.clone();
                        // The request shows what was sent; the responses
                        // are what make a project large.
                        for evidence in &mut issue.evidence {
                            evidence.response = None;
                            evidence.response_marks = Vec::new();
                        }
                        Waiting {
                            id: p.id.clone(),
                            kind: p.kind.map(str::to_string),
                            delivery: p.delivery.clone(),
                            issue,
                        }
                    })
                    .collect();
                room -= waiting.len();
                waiting.reverse();
                Kept {
                    session: slot.kept.session.clone(),
                    waiting,
                    reported: (reported.iter())
                        .filter(|r| r.starts_with(cid))
                        .cloned()
                        .collect(),
                }
            })
            .filter(|kept| !kept.waiting.is_empty())
            .take(MAX_SESSIONS)
            .collect();
        out.reverse();
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(cid: &str, created: u64) -> SavedSession {
        SavedSession {
            server: "oast.test".into(),
            correlation_id: cid.into(),
            secret: "kept-secret".into(),
            private_key: "kept-key".into(),
            created,
        }
    }

    fn issue() -> ScanIssue {
        ScanIssue {
            id: 1,
            sev: "high".into(),
            name: "SQL injection".into(),
            host: "h".into(),
            path: "/".into(),
            detail: "d".into(),
            false_positive: false,
            confidence: "Certain".into(),
            ts: 0,
            type_id: 0,
            evidence: Vec::new(),
            ident: String::new(),
            base_url: None,
            insertion_point: String::new(),
        }
    }

    #[test]
    fn what_waits_is_saved_and_proved_after_a_restart() {
        let first = OobState::default();
        first.keep(session("aaaa", 100));
        first.keep(session("empty", 100));
        first.register("aaaa-one".into(), Some("DNS"), issue());
        first.register("local-listener".into(), Some("DNS"), issue());
        let saved = first.export_kept(200);
        assert_eq!(saved.len(), 1, "only what something waits on");
        assert_eq!(saved[0].waiting.len(), 1);
        assert!(first.export_kept(100 + KEPT_FOR).is_empty(), "too old");

        let next = OobState::default();
        next.load_kept(saved);
        // Not taken up: nothing waits, and it is saved again as it was.
        assert!(!next.waits_for("aaaa"));
        assert_eq!(next.export_kept(200)[0].waiting.len(), 1);
        assert!(next.kept_sessions("other.test").is_empty());
        assert_eq!(next.kept_sessions("OAST.test"), [session("aaaa", 100)]);
        assert_eq!(next.take_up("aaaa"), 1);
        assert_eq!(next.take_up("aaaa"), 0);
        assert!(next.waits_for("aaaa"));
        assert_eq!(
            next.export_kept(200)[0].waiting[0].kind.as_deref(),
            Some("DNS")
        );
    }

    #[test]
    fn debug_output_holds_no_secret() {
        let shown = format!("{:?}", session("aaaa", 0));
        assert!(
            !shown.contains("kept-secret") && !shown.contains("kept-key"),
            "{shown}"
        );
    }
}
