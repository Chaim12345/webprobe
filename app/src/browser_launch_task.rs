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
    fn launch_permit_prevents_overlapping_browser_startups() {
        let permit = LaunchPermit::acquire().expect("first launch should acquire the permit");
        assert!(LaunchPermit::acquire().is_none());

        drop(permit);

        assert!(LaunchPermit::acquire().is_some());
    }
}
