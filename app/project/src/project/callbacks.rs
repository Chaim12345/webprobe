//! The Collaborator sessions a project keeps (see
//! `webprobe_collab::oob::Kept`). Their secrets and keys read the calls made
//! to the ids in the file.

use serde::{Deserialize, Serialize};
use webprobe_collab::oob::{Kept, SavedSession, Waiting};

use super::ProjectIssue;

#[derive(Clone, Serialize, Deserialize)]
pub struct ProjectCallbacks {
    pub server: String,
    pub correlation_id: String,
    pub secret: String,
    pub private_key: String,
    #[serde(default)]
    pub created: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reported: Vec<String>,
    #[serde(default)]
    pub waiting: Vec<ProjectWaiting>,
}

/// An id a check embedded, and the issue a call to it proves.
#[derive(Clone, Serialize, Deserialize)]
pub struct ProjectWaiting {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub delivery: String,
    pub issue: ProjectIssue,
}

impl ProjectCallbacks {
    fn of(kept: &Kept) -> Self {
        ProjectCallbacks {
            server: kept.session.server.clone(),
            correlation_id: kept.session.correlation_id.clone(),
            secret: kept.session.secret.clone(),
            private_key: kept.session.private_key.clone(),
            created: kept.session.created,
            reported: kept.reported.clone(),
            waiting: (kept.waiting.iter())
                .map(|w| ProjectWaiting {
                    id: w.id.clone(),
                    kind: w.kind.clone(),
                    delivery: w.delivery.clone(),
                    issue: ProjectIssue::from_issue(&w.issue),
                })
                .collect(),
        }
    }

    fn to_kept(&self) -> Kept {
        Kept {
            session: SavedSession {
                server: self.server.clone(),
                correlation_id: self.correlation_id.clone(),
                secret: self.secret.clone(),
                private_key: self.private_key.clone(),
                created: self.created,
            },
            reported: self.reported.clone(),
            waiting: (self.waiting.iter())
                .map(|w| Waiting {
                    id: w.id.clone(),
                    kind: w.kind.clone(),
                    delivery: w.delivery.clone(),
                    issue: w.issue.to_issue(),
                })
                .collect(),
        }
    }
}

/// What the project saves of `shared`'s sessions.
pub fn capture(shared: &crate::net::Shared) -> Vec<ProjectCallbacks> {
    let kept = shared.oob.export_kept(webprobe_support::util::now_secs());
    kept.iter().map(ProjectCallbacks::of).collect()
}

/// Hand the project's sessions to `shared`. They are asked for only once a run
/// uses their server.
pub fn restore(shared: &crate::net::Shared, callbacks: &[ProjectCallbacks]) {
    let kept = callbacks.iter().map(ProjectCallbacks::to_kept).collect();
    shared.oob.load_kept(kept);
}
