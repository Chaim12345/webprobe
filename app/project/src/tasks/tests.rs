// Tests of `tasks::tests` that open a project file.

use super::*;
use crate::net::Shared;
use webprobe_support::tasks::{TaskKind, TaskState};

/// As Burp, a finished or cancelled task stays on the Dashboard of the
/// reopened project with its counts, and is not run again.
#[test]
fn a_renamed_task_keeps_its_name_when_the_project_is_reopened() {
    let shared = Shared::in_memory();
    let _busy = webprobe_scan_state::scan_run::try_claim(&shared.scan).unwrap();
    let open = enqueue(&shared, "Audit of one", TaskKind::Audit(Vec::new()));
    let ended = enqueue(&shared, "Audit of two", TaskKind::Audit(Vec::new()));
    cancel(&shared, ended);
    assert!(rename(&shared, open, "  Login pages  "));
    assert!(rename(&shared, ended, "Old run"));
    assert!(!rename(&shared, open, "   "), "a blank name is refused");
    assert!(!rename(&shared, ended + 100, "nobody"));
    let text = serde_json::to_string(&crate::project::ProjectScanTask::save_all(&shared)).unwrap();
    let back: Vec<crate::project::ProjectScanTask> = serde_json::from_str(&text).unwrap();
    let reopened = Shared::in_memory();
    let _busy2 = webprobe_scan_state::scan_run::try_claim(&reopened.scan).unwrap();
    crate::project::ProjectScanTask::restore_all(&back, &reopened);
    let names: Vec<String> = reopened
        .tasks
        .lock()
        .iter()
        .map(|t| t.name.clone())
        .collect();
    assert_eq!(names, ["Login pages", "Old run"]);
}

#[test]
fn rows_follow_their_task_to_its_new_id_on_reopen() {
    let shared = Shared::in_memory();
    let _busy = webprobe_scan_state::scan_run::try_claim(&shared.scan).unwrap();
    // Ids with gaps: tasks 1 and 3 are kept, 2 was removed.
    let first = enqueue(&shared, "first", TaskKind::Audit(Vec::new()));
    let gone = enqueue(&shared, "gone", TaskKind::Audit(Vec::new()));
    let third = enqueue(&shared, "third", TaskKind::Audit(Vec::new()));
    for id in [first, gone, third] {
        cancel(&shared, id);
    }
    shared.tasks.lock().retain(|t| t.id != gone);
    let text = serde_json::to_string(&crate::project::ProjectScanTask::save_all(&shared)).unwrap();
    let back: Vec<crate::project::ProjectScanTask> = serde_json::from_str(&text).unwrap();
    // The reopening session has handed out ids of its own already.
    let reopened = Shared::in_memory();
    let _busy2 = webprobe_scan_state::scan_run::try_claim(&reopened.scan).unwrap();
    for name in ["other", "another"] {
        let other = enqueue(&reopened, name, TaskKind::Audit(Vec::new()));
        cancel(&reopened, other);
    }
    reopened.tasks.lock().clear();
    let ids = crate::project::RestoredTaskIds::reserve(&back, &reopened);
    crate::project::ProjectScanTask::restore_reserved(&back, &reopened, &ids);
    let now = |name: &str| {
        reopened
            .tasks
            .lock()
            .iter()
            .find(|t| t.name == name)
            .map(|t| t.id)
            .unwrap()
    };
    assert_ne!(now("third"), third, "the id changed, which is the case");
    assert_eq!(ids.logger_task(first), now("first"));
    assert_eq!(ids.logger_task(third), now("third"));
    assert_eq!(ids.audit_task(Some(third)), Some(now("third")));
    // A row of the removed task: its old number is not left to match
    // another task's new id. A Logger row belongs to no task; an
    // Audit log row keeps a task id, one that no task has.
    assert_eq!(ids.logger_task(gone), 0);
    let orphan = ids.audit_task(Some(gone)).unwrap();
    assert!(orphan != 0 && reopened.tasks.lock().iter().all(|t| t.id != orphan));
    // No task, the live audit and a scan outside the queue stay.
    assert_eq!(ids.logger_task(0), 0);
    assert_eq!(
        (ids.audit_task(None), ids.audit_task(Some(0))),
        (None, Some(0))
    );
    // A file with every task removed: no row keeps a task's number.
    let none = crate::project::RestoredTaskIds::reserve(&[], &reopened);
    assert_eq!(none.logger_task(7), 0);
    // An older file, saved without ids: rows keep their number.
    let mut old = back.clone();
    old.iter_mut().for_each(|t| t.id = 0);
    let ids = crate::project::RestoredTaskIds::reserve(&old, &reopened);
    assert_eq!((ids.logger_task(7), ids.audit_task(Some(7))), (7, Some(7)));
}

#[test]
fn an_ended_task_is_kept_with_the_project_and_not_rerun() {
    let shared = Shared::in_memory();
    let busy = webprobe_scan_state::scan_run::try_claim(&shared.scan).unwrap();
    let id = enqueue(&shared, "done one", TaskKind::Audit(Vec::new()));
    {
        let mut tasks = shared.tasks.lock();
        let t = tasks.iter_mut().find(|t| t.id == id).unwrap();
        t.state = TaskState::Finished;
        t.done = 1;
        t.total = Some(1);
        t.issues_found = 3;
        t.errors = 2;
        t.finished = Some(1_760_000_000);
    }
    shared.scan.set_sends(id, 214);
    let cancelled = enqueue(&shared, "stopped", TaskKind::Audit(Vec::new()));
    cancel(&shared, cancelled);
    let saved = crate::project::ProjectScanTask::save_all(&shared);
    assert_eq!(saved.len(), 2);
    let text = serde_json::to_string(&saved).unwrap();
    let back: Vec<crate::project::ProjectScanTask> = serde_json::from_str(&text).unwrap();
    let reopened = Shared::in_memory();
    let busy2 = webprobe_scan_state::scan_run::try_claim(&reopened.scan).unwrap();
    crate::project::ProjectScanTask::restore_all(&back, &reopened);
    let tasks = reopened.tasks.lock().clone();
    assert_eq!(tasks.len(), 2);
    let t = &tasks[0];
    assert_eq!(
        (
            t.name.as_str(),
            t.state,
            t.done,
            t.total,
            t.issues_found,
            t.errors,
            t.finished
        ),
        (
            "done one",
            TaskState::Finished,
            1,
            Some(1),
            3,
            2,
            Some(1_760_000_000)
        )
    );
    assert_eq!(reopened.scan.sends_of(t.id), 214);
    assert_eq!(tasks[1].state, TaskState::Cancelled);
    assert!(
        claim_next(&reopened).is_none(),
        "an ended task is never run"
    );
    drop((busy, busy2));
}

/// #875 review: a saved queued task keeps its settings when the project
/// is opened again, whatever is in force then.
#[test]
fn a_saved_queued_task_keeps_its_settings() {
    let shared = Shared::in_memory();
    let busy = webprobe_scan_state::scan_run::try_claim(&shared.scan).unwrap();
    let mut theirs = TaskScanSettings::current(&shared);
    theirs.speed = 2;
    theirs.accuracy = 0;
    theirs.extra_checks = true;
    theirs.concurrency = 4;
    theirs.config.disabled_checks = ["off".to_string()].into();
    theirs.config.crawl.max_depth = 3;
    let id = enqueue_with(&shared, "q", TaskKind::Audit(Vec::new()), theirs.clone());
    let saved = crate::project::ProjectScanTask::save_all(&shared);
    assert_eq!(saved.len(), 1);
    let text = serde_json::to_string(&saved).unwrap();
    let back: Vec<crate::project::ProjectScanTask> = serde_json::from_str(&text).unwrap();
    let reopened = Shared::in_memory();
    let busy2 = webprobe_scan_state::scan_run::try_claim(&reopened.scan).unwrap();
    crate::project::ProjectScanTask::restore_all(&back, &reopened);
    let new_id = reopened.tasks.lock()[0].id;
    let got = queued_settings(&reopened, new_id).expect("restored with its settings");
    assert_eq!(
        (got.speed, got.accuracy, got.extra_checks, got.concurrency),
        (2, 0, true, 4)
    );
    assert_eq!(got.config.disabled_checks, theirs.config.disabled_checks);
    assert_eq!(got.config.crawl.max_depth, 3);
    // An older file's task (no settings) takes what is in force.
    let mut old = back.clone();
    old[0].settings = None;
    crate::project::ProjectScanTask::restore_all(&old, &reopened);
    let older = reopened.tasks.lock()[1].id;
    assert_eq!(
        queued_settings(&reopened, older),
        Some(TaskScanSettings::current(&reopened))
    );
    drop((busy, busy2));
    let _ = id;
}
