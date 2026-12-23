//! UG-2: live active audits. `net::live_tasks` collects what each one takes;
//! here the queue becomes scan tasks, so the items are audited by the task
//! runner like any other audit: under the task's settings and resource pool,
//! listed, pausable and cancellable. One scan task a live task at a time,
//! with what arrived while the one before it ran.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::net::{LiveTask, LiveTasks, LiveUrlScope, Shared, history_host, live_tasks};
use crate::resource_pool::NewPool;
use crate::scan_config::ProjectScanner;
use crate::tasks::{self, TaskKind, TaskScanSettings};

/// Items one scan task takes at most; the rest wait for the next one.
pub const BATCH_MAX: usize = 50;

crate::net::tool_slot!(
    /// Set once the feeder thread has been started for this `Shared`.
    FeederStarted(AtomicBool)
);

/// Put an active audit's scanner settings and own pool into the task.
pub fn configure(task: &mut LiveTask, settings: &TaskScanSettings, pool: Option<&NewPool>) {
    task.settings = serde_json::to_value(settings.to_saved()).ok();
    task.pool = pool.and_then(|p| serde_json::to_value(p).ok());
}

/// The settings the task was made with.
fn settings_of(task: &LiveTask) -> Option<TaskScanSettings> {
    let saved: ProjectScanner = serde_json::from_value(task.settings.clone()?).ok()?;
    Some(TaskScanSettings::from_saved(&saved))
}

/// The pool the task made for itself.
fn pool_of(task: &LiveTask) -> Option<NewPool> {
    serde_json::from_value(task.pool.clone()?).ok()
}

/// Add a live task and make sure active queues are served. Returns its id.
pub fn add(shared: &Arc<Shared>, task: LiveTask) -> u64 {
    let id = live_tasks(shared).add(task);
    ensure_feeder(shared);
    id
}

/// Start the thread that turns queued items into scan tasks, once per
/// `Shared`. A front end calls this at start-up, so tasks restored with a
/// project are served too. The thread holds the engine only while it works.
pub fn ensure_feeder(shared: &Arc<Shared>) {
    let started: FeederStarted = shared.tool_state.get_or_insert();
    if started.swap(true, Ordering::SeqCst) {
        return;
    }
    let weak = Arc::downgrade(shared);
    let spawned = webprobe_support::util::try_spawn_named("live-active", move || {
        while let Some(shared) = weak.upgrade() {
            feed(&shared);
            tasks::wait_for_change(&shared, Duration::from_millis(200));
        }
    });
    if spawned.is_err() {
        started.store(false, Ordering::SeqCst);
        webprobe_support::notice::toast(
            webprobe_support::notice::Level::Warn,
            "could not start the live audit thread; queued items wait",
        );
    }
}

/// One pass: drop the scan tasks that ended, then start one for each active
/// audit with items waiting. Nothing starts while task execution is paused.
pub fn feed(shared: &Arc<Shared>) {
    let live = live_tasks(shared);
    let _feeding = live.feeding();
    for (id, scan_id) in live.batches() {
        let found = (shared.tasks.lock().iter())
            .find(|t| t.id == scan_id)
            .map(|t| (t.state.is_open(), t.done));
        if found.is_some_and(|(open, _)| open) || shared.scan.is_active(scan_id) {
            continue;
        }
        live.ended(id, found.map_or(0, |(_, done)| done));
        // The live card keeps the count; the list would otherwise grow with
        // every batch.
        tasks::remove(shared, scan_id);
        crate::resource_pool::drop_task_pool(shared, scan_id);
    }
    if tasks::engine_paused(shared) {
        return;
    }
    for task in live.ready() {
        start_batch(shared, &live, &task);
    }
}

fn start_batch(shared: &Arc<Shared>, live: &LiveTasks, task: &LiveTask) {
    let mut locations = Vec::new();
    let mut entries = Vec::new();
    for (location, entry) in live.drain(task.id, BATCH_MAX) {
        // The suite scope may have changed while the item waited.
        if task.url_scope == LiveUrlScope::Suite {
            let url = history_host(&entry) + &entry.path;
            let scope = shared.scope.lock();
            if !(scope.has_includes() && scope.in_scope(&url)) {
                drop(scope);
                live.forget(task.id, &location);
                continue;
            }
        }
        locations.push(location);
        entries.push(entry);
    }
    if entries.is_empty() {
        return;
    }
    let mut settings = settings_of(task).unwrap_or_else(|| TaskScanSettings::current(shared));
    let name = webprobe_support::util::plurals(format!(
        "Live audit (active) {}: {} item(s)",
        task.id,
        entries.len()
    ));
    let config = if task.configs.is_empty() {
        "Current scan settings".to_string()
    } else {
        task.configs.join(", ")
    };
    // Both registered before the runner can claim the scan task.
    let scan_id = tasks::reserve_ids(shared, 1);
    // A listed pool is shared with its other tasks; one the project no
    // longer lists stays the task's own.
    if let Some(pool) = pool_of(task) {
        if crate::resource_pool::find_pool(shared, &pool.name).is_some() {
            settings.pool = Some(pool.name);
        } else {
            crate::resource_pool::set_task_pool(shared, scan_id, &pool);
        }
    }
    live.started(task.id, scan_id, locations);
    tasks::enqueue_reserved(
        shared,
        scan_id,
        name,
        TaskKind::Audit(entries),
        settings,
        false,
    );
    tasks::set_config_name(shared, scan_id, Some(config));
}

/// Pause or resume a live task, and the scan task auditing for it.
pub fn set_paused(shared: &Shared, id: u64, paused: bool) {
    let live = live_tasks(shared);
    live.set_paused(id, paused);
    if let Some(scan_id) = live.batch_of(id) {
        if paused {
            tasks::pause(shared, scan_id);
        } else {
            tasks::resume(shared, scan_id);
        }
    }
}

/// Delete a live task; an audit running for it is cancelled.
pub fn remove(shared: &Shared, id: u64) {
    let live = live_tasks(shared);
    let _feeding = live.feeding();
    if let Some(scan_id) = live.batch_of(id) {
        tasks::cancel(shared, scan_id);
        tasks::remove(shared, scan_id);
        crate::resource_pool::drop_task_pool(shared, scan_id);
    }
    live.remove(id);
}

/// Wait until the active queues are audited, at most `timeout`. False when
/// some were still waiting or running, or task execution is paused with
/// items waiting.
pub fn wait_idle(shared: &Arc<Shared>, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        feed(shared);
        if live_tasks(shared).idle() {
            return true;
        }
        if tasks::engine_paused(shared) || Instant::now() >= deadline {
            return false;
        }
        tasks::wait_for_change(shared, Duration::from_millis(100));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::{LiveCrawlOptions, LiveKind, SendContext, observe_exchange};
    use std::io::{Read, Write};
    use webprobe_support::sync::Mutex;

    /// A loopback site that records each request line.
    fn site() -> (u16, Arc<Mutex<Vec<String>>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        std::thread::spawn(move || {
            for mut s in listener.incoming().flatten() {
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 8192];
                let n = s.read(&mut buf).unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]);
                log.lock()
                    .push(head.lines().next().unwrap_or("").to_string());
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            }
        });
        (port, seen)
    }

    fn active(scope: LiveUrlScope, skip_duplicates: bool) -> LiveTask {
        LiveTask {
            id: 0,
            kind: LiveKind::Audit,
            proxy: true,
            repeater: false,
            intruder: false,
            url_scope: scope,
            skip_duplicates,
            paused: false,
            taken: Vec::new(),
            crawl: LiveCrawlOptions::default(),
            active: true,
            configs: Vec::new(),
            settings: None,
            pool: None,
        }
    }

    fn proxied(shared: &Shared, port: u16, path: &str) {
        let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        observe_exchange(
            shared,
            &SendContext::capture(),
            "Proxy",
            "127.0.0.1",
            port,
            false,
            req.as_bytes(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        );
    }

    fn include(shared: &Shared, port: u16) {
        assert!(
            shared
                .scope
                .lock()
                .add_url(&format!("http://127.0.0.1:{port}/"), true)
        );
    }

    #[test]
    fn an_item_seen_twice_is_queued_once_with_deduplication_and_twice_without() {
        for (skip, want) in [(true, 1), (false, 2)] {
            let shared = Shared::in_memory();
            include(&shared, 9);
            let id = live_tasks(&shared).add(active(LiveUrlScope::Suite, skip));
            proxied(&shared, 9, "/a?q=1");
            proxied(&shared, 9, "/a?q=2");
            assert_eq!(live_tasks(&shared).queued(id), want, "skip={skip}");
        }
    }

    #[test]
    fn suite_scope_never_queues_an_out_of_scope_item_and_everything_does() {
        let shared = Shared::in_memory();
        let suite = live_tasks(&shared).add(active(LiveUrlScope::Suite, false));
        let all = live_tasks(&shared).add(active(LiveUrlScope::Everything, false));
        proxied(&shared, 9, "/a");
        assert_eq!(live_tasks(&shared).queued(suite), 0, "no include rule");
        include(&shared, 9);
        proxied(&shared, 10, "/a");
        assert_eq!(live_tasks(&shared).queued(suite), 0, "another port");
        proxied(&shared, 9, "/a");
        assert_eq!(live_tasks(&shared).queued(suite), 1);
        assert_eq!(live_tasks(&shared).queued(all), 3);
    }

    #[test]
    fn pausing_task_execution_or_the_task_holds_the_queue() {
        let shared = Shared::in_memory();
        include(&shared, 9);
        tasks::set_task_execution_paused(&shared, true);
        let id = live_tasks(&shared).add(active(LiveUrlScope::Suite, false));
        proxied(&shared, 9, "/a?q=1");
        feed(&shared);
        assert_eq!(live_tasks(&shared).queued(id), 1, "execution paused");
        assert!(shared.tasks.lock().is_empty());
        set_paused(&shared, id, true);
        tasks::set_task_execution_paused(&shared, false);
        feed(&shared);
        assert_eq!(live_tasks(&shared).queued(id), 1, "task paused");
        assert!(shared.tasks.lock().is_empty());
        proxied(&shared, 9, "/b");
        assert_eq!(
            live_tasks(&shared).queued(id),
            1,
            "a paused task takes nothing"
        );
    }

    #[test]
    fn the_settings_and_pool_of_a_task_are_read_back_as_given() {
        let shared = Shared::in_memory();
        let mut task = active(LiveUrlScope::Suite, false);
        let mut settings = TaskScanSettings::current(&shared);
        settings.speed = 2;
        let pool = NewPool {
            name: "slow".into(),
            limit: 2,
            options: crate::resource_pool::PoolOptions {
                throttle_interval_enabled: true,
                ..Default::default()
            },
        };
        configure(&mut task, &settings, Some(&pool));
        assert_eq!(settings_of(&task).map(|s| s.speed), Some(2));
        assert_eq!(pool_of(&task), Some(pool));
        configure(&mut task, &settings, None);
        assert_eq!(pool_of(&task), None);
    }

    #[test]
    fn items_not_yet_audited_are_not_saved_as_taken() {
        let shared = Shared::in_memory();
        live_tasks(&shared).add(active(LiveUrlScope::Everything, true));
        proxied(&shared, 9, "/a");
        assert!(live_tasks(&shared).save_list()[0].taken.is_empty());
    }

    #[test]
    fn a_live_active_audit_sends_to_the_item_in_scope_and_never_to_the_other() {
        crate::scan::register_scan_hooks();
        crate::scan::register_task_ops();
        let shared = Shared::in_memory();
        let (inside, inside_log) = site();
        let (outside, outside_log) = site();
        include(&shared, inside);
        let id = live_tasks(&shared).add(active(LiveUrlScope::Suite, true));
        proxied(&shared, outside, "/no?q=1");
        proxied(&shared, inside, "/yes?q=1");
        assert!(wait_idle(&shared, Duration::from_secs(120)));
        assert!(inside_log.lock().iter().any(|l| l.contains("/yes")));
        assert!(outside_log.lock().is_empty());
        assert_eq!(live_tasks(&shared).cards()[0].audited, 1);
        assert_eq!(live_tasks(&shared).queued(id), 0);
        assert!(
            shared.tasks.lock().is_empty(),
            "the batch is not listed after"
        );
    }
}
