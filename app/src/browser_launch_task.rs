use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use webprobe_core::net::Shared;

static LAUNCH_IN_PROGRESS: AtomicBool = AtomicBool::new(false);

struct LaunchPermit;

impl LaunchPermit {
    fn acquire() -> Option<Self> {
        LAUNCH_IN_PROGRESS
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Self)
    }
}

impl Drop for LaunchPermit {
    fn drop(&mut self) {
        LAUNCH_IN_PROGRESS.store(false, Ordering::Release);
    }
}

fn spawn_browser_worker<F>(work: F) -> std::io::Result<std::thread::JoinHandle<()>>
where
    F: FnOnce() + Send + 'static,
{
    webprobe_core::util::try_spawn_named("browser-launch", work)
}

/// Finish any in-flight startup before the caller closes registered browsers.
pub(crate) fn wait_for_pending_launch(shared: &Shared) {
    while !webprobe_core::util::wait_for_workers(
        |name| name == "browser-launch",
        std::time::Duration::from_secs(10),
    ) {
        shared.log("Browser launch is still active; shutdown is waiting before browser cleanup");
    }
}

/// Start the synchronous browser probe off the UI thread and report its result
/// through the process-wide toast queue.
pub(crate) fn launch_preconfigured_browser(shared: &Arc<Shared>) {
    let Some(permit) = LaunchPermit::acquire() else {
        crate::feedback::toast(
            crate::feedback::Level::Info,
            "A preconfigured browser launch is already in progress",
        );
        return;
    };

    // The user's browser data and logging choices, read by the launcher.
    webprobe_core::tool_settings::set_browser_user(
        shared,
        crate::tool_pages::browser_user_options(),
    );
    // Whether the browser gets a DevTools pipe is decided when it starts.
    crate::dom_invader_ui::apply_prefs(shared, false);
    let shared = Arc::clone(shared);
    crate::feedback::toast(
        crate::feedback::Level::Info,
        "Starting the preconfigured browser…",
    );
    let spawned = spawn_browser_worker(move || {
        let _permit = permit;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            crate::browser_launch::launch_preconfigured_browser(&shared)
        }));
        match result {
            Ok(Ok(name)) => crate::feedback::toast(
                crate::feedback::Level::Success,
                format!("Launched {name} with the proxy preconfigured"),
            ),
            Ok(Err(error)) => crate::feedback::toast(crate::feedback::Level::Error, error),
            Err(payload) => {
                let details = payload
                    .downcast_ref::<&str>()
                    .copied()
                    .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
                    .unwrap_or("unknown panic");
                shared.log(&format!("Preconfigured browser launch panicked: {details}"));
                crate::feedback::toast(
                    crate::feedback::Level::Error,
                    "Browser launch failed unexpectedly; see the event log",
                );
            }
        }
    });
    if let Err(error) = spawned {
        LAUNCH_IN_PROGRESS.store(false, Ordering::Release);
        crate::feedback::toast(
            crate::feedback::Level::Error,
            format!("Could not start the browser launch worker: {error}"),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browser_launch_work_runs_off_the_calling_thread() {
        let caller = std::thread::current().id();
        let (send, receive) = std::sync::mpsc::channel();
        let worker = spawn_browser_worker(move || {
            send.send(std::thread::current().id()).unwrap();
        })
        .unwrap();

        assert_ne!(
            receive
                .recv_timeout(std::time::Duration::from_secs(2))
                .unwrap(),
            caller
        );
        worker.join().unwrap();
    }

    #[test]
    fn shutdown_waits_for_the_browser_worker() {
        let shared = Arc::new(Shared::in_memory());
        let (started_send, started_receive) = std::sync::mpsc::channel();
        let (release_send, release_receive) = std::sync::mpsc::channel();
        let (finished_send, finished_receive) = std::sync::mpsc::channel();
        let worker = spawn_browser_worker(move || {
            started_send.send(()).unwrap();
            release_receive.recv().unwrap();
        })
        .unwrap();
        started_receive
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap();

        let waiting_shared = Arc::clone(&shared);
        let waiter = std::thread::spawn(move || {
            wait_for_pending_launch(&waiting_shared);
            finished_send.send(()).unwrap();
        });
        assert!(
            finished_receive
                .recv_timeout(std::time::Duration::from_millis(30))
                .is_err(),
            "shutdown must not finish while browser startup is still active"
        );
        release_send.send(()).unwrap();
        finished_receive
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap();
        worker.join().unwrap();
        waiter.join().unwrap();
    }

    #[test]
    fn launch_permit_prevents_overlapping_browser_startups() {
        let permit = LaunchPermit::acquire().expect("first launch should acquire the permit");
        assert!(LaunchPermit::acquire().is_none());

        drop(permit);

        assert!(LaunchPermit::acquire().is_some());
    }
}
