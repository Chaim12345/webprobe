//! Settings > Suite > Performance: a file of WebProbe's own speed and memory.
//!
//! The window counts its frames as it draws them; a thread of its own turns
//! the counts into one row of a CSV file every ten seconds, so writing never
//! delays a frame and a window at rest is still in the file. The file holds
//! numbers only: no hosts, no messages, no file names.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use webprobe_core::net::Shared;

/// Time between two rows.
const EVERY: Duration = Duration::from_secs(10);

const HEADER: &str = "unix_time,memory_mb,cpu_percent_of_one_core,frames,mean_frame_ms,longest_frame_ms,proxied_messages,history_rows\n";

/// The frames drawn since the last row.
#[derive(Default)]
struct Frames {
    count: AtomicU64,
    total_us: AtomicU64,
    longest_us: AtomicU64,
}

impl Frames {
    fn add(&self, seconds: f32) {
        let us = (f64::from(seconds) * 1e6) as u64;
        self.count.fetch_add(1, Ordering::Relaxed);
        self.total_us.fetch_add(us, Ordering::Relaxed);
        self.longest_us.fetch_max(us, Ordering::Relaxed);
    }

    /// Count, mean and longest in milliseconds; starts again from nothing.
    fn take(&self) -> (u64, f64, f64) {
        let count = self.count.swap(0, Ordering::Relaxed);
        let total = self.total_us.swap(0, Ordering::Relaxed) as f64;
        let longest = self.longest_us.swap(0, Ordering::Relaxed) as f64;
        (
            count,
            total / 1000.0 / count.max(1) as f64,
            longest / 1000.0,
        )
    }
}

struct Running {
    dir: String,
    file: PathBuf,
    frames: Arc<Frames>,
    problem: Arc<Mutex<Option<String>>>,
    /// Dropped with this value, which ends the thread.
    _stop: Sender<()>,
}

/// The log of this window; it runs while the setting names a folder.
#[derive(Default)]
pub struct PerfLog {
    running: Option<Running>,
}

impl PerfLog {
    /// Once a frame: follow the setting and count the frame before this one.
    pub fn frame(&mut self, shared: &Arc<Shared>, seconds: Option<f32>) {
        let changed = crate::ui_prefs::with(|p| {
            let now = self.running.as_ref().map_or("", |r| r.dir.as_str());
            (p.suite.perf_dir != now).then(|| p.suite.perf_dir.clone())
        });
        if let Some(dir) = changed {
            self.running = (!dir.is_empty()).then(|| start(dir, shared, EVERY));
        }
        if let (Some(run), Some(seconds)) = (&self.running, seconds) {
            run.frames.add(seconds);
        }
    }

    /// What the settings page says: the file, or why nothing is written.
    pub fn status(&self) -> Option<Result<PathBuf, String>> {
        let run = self.running.as_ref()?;
        let problem = run.problem.lock().unwrap_or_else(PoisonError::into_inner);
        Some(match &*problem {
            Some(why) => Err(why.clone()),
            None => Ok(run.file.clone()),
        })
    }
}

fn start(dir: String, shared: &Arc<Shared>, every: Duration) -> Running {
    let file = Path::new(&dir).join(format!(
        "webprobe-performance-{}-{}.csv",
        webprobe_core::util::now_secs(),
        std::process::id()
    ));
    let frames = Arc::new(Frames::default());
    let problem = Arc::new(Mutex::new(None));
    let (stop, stopped) = channel::<()>();
    let (path, counts, said) = (file.clone(), Arc::clone(&frames), Arc::clone(&problem));
    // Weak: the log does not keep a closed project's messages in memory.
    let shared: Weak<Shared> = Arc::downgrade(shared);
    webprobe_core::util::spawn_contained("performance-log", move || {
        let mut usage = Usage::new();
        let mut wrote = append(&path, HEADER);
        loop {
            *said.lock().unwrap_or_else(PoisonError::into_inner) =
                wrote.as_ref().err().map(ToString::to_string);
            match stopped.recv_timeout(every) {
                Err(RecvTimeoutError::Timeout) => {}
                _ => return,
            }
            let Some(shared) = shared.upgrade() else {
                return;
            };
            let line = row(&mut usage, &counts, &shared);
            drop(shared);
            wrote = append(&path, &line);
        }
    });
    Running {
        dir,
        file,
        frames,
        problem,
        _stop: stop,
    }
}

/// Reads this process's own use of the machine.
struct Usage {
    sys: sysinfo::System,
    #[cfg(target_os = "linux")]
    before: Option<(std::time::Instant, f64)>,
}

impl Usage {
    /// The first reading is what the next one's processor time counts from.
    fn new() -> Self {
        let mut usage = Usage {
            sys: sysinfo::System::new(),
            #[cfg(target_os = "linux")]
            before: None,
        };
        usage.now();
        usage
    }

    /// Resident memory in MB, and processor time since the last reading in
    /// percent of one core.
    fn now(&mut self) -> (f64, f64) {
        let pid = sysinfo::Pid::from_u32(std::process::id());
        let only = sysinfo::ProcessesToUpdate::Some(&[pid]);
        self.sys.refresh_processes(only, true);
        let Some(process) = self.sys.process(pid) else {
            return (0.0, 0.0);
        };
        let memory = process.memory() as f64 / 1_048_576.0;
        #[cfg(not(target_os = "linux"))]
        let cpu = f64::from(process.cpu_usage());
        #[cfg(target_os = "linux")]
        let cpu = self.cpu_since_last();
        (memory, cpu)
    }

    /// On Linux sysinfo gives a share of the processor only after it has read
    /// every process of the machine; one line about this one is enough.
    #[cfg(target_os = "linux")]
    fn cpu_since_last(&mut self) -> f64 {
        let Some(used) = cpu_seconds() else {
            return 0.0;
        };
        let now = std::time::Instant::now();
        let before = self.before.replace((now, used));
        before.map_or(0.0, |(then, was)| {
            100.0 * (used - was) / now.duration_since(then).as_secs_f64().max(0.001)
        })
    }
}

/// Processor time of this process so far, its own and the kernel's for it.
#[cfg(target_os = "linux")]
fn cpu_seconds() -> Option<f64> {
    /// What `/proc` counts in, on every Linux there is a build for.
    const TICKS_A_SECOND: f64 = 100.0;
    let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    // The program's name ends at the last bracket; fields 14 and 15 are the
    // 12th and 13th after it.
    let mut fields = stat.rsplit_once(')')?.1.split_whitespace().skip(11);
    let user: f64 = fields.next()?.parse().ok()?;
    let system: f64 = fields.next()?.parse().ok()?;
    Some((user + system) / TICKS_A_SECOND)
}

fn row(usage: &mut Usage, frames: &Frames, shared: &Shared) -> String {
    let (memory, cpu) = usage.now();
    let (count, mean, longest) = frames.take();
    format!(
        "{},{memory:.1},{cpu:.1},{count},{mean:.2},{longest:.2},{},{}\n",
        webprobe_core::util::now_secs(),
        shared.conn.messages.load(Ordering::Relaxed),
        shared.history.len(),
    )
}

/// Opened for each row, so the file can be moved or deleted while it grows.
fn append(path: &Path, text: &str) -> std::io::Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    let fresh = file.metadata()?.len() == 0;
    if fresh && text != HEADER {
        file.write_all(HEADER.as_bytes())?;
    }
    file.write_all(text.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("wp-perf-{name}-{}", std::process::id()))
    }

    fn until<T>(mut look: impl FnMut() -> Option<T>) -> T {
        let end = std::time::Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(found) = look() {
                return found;
            }
            assert!(std::time::Instant::now() < end, "nothing within 20 s");
            std::thread::yield_now();
        }
    }

    #[test]
    fn rows_of_numbers_are_written_until_the_log_is_dropped() {
        let dir = folder("rows");
        std::fs::create_dir_all(&dir).unwrap();
        let shared = Shared::in_memory();
        let held = Arc::strong_count(&shared);
        let run = start(
            dir.to_string_lossy().into_owned(),
            &shared,
            Duration::from_millis(300),
        );
        run.frames.add(0.004);
        run.frames.add(0.008);
        let file = run.file.clone();
        let text = until(|| {
            std::fs::read_to_string(&file)
                .ok()
                .filter(|t| t.lines().count() >= 3 && t.ends_with('\n'))
        });
        let mut lines = text.lines();
        assert_eq!(lines.next(), Some(HEADER.trim_end()));
        let rows: Vec<Vec<f64>> = lines
            .map(|l| l.split(',').map(|c| c.parse().expect("a number")).collect())
            .collect();
        assert!(
            rows.iter()
                .all(|r| r.len() == HEADER.split(',').count() && r[1] > 0.0),
            "{text}"
        );
        // This thread has been busy all the time.
        assert!(rows.iter().any(|r| r[2] > 1.0), "{text}");
        // Both frames are in the file once, with their mean and the longest.
        let drawn: Vec<_> = rows.iter().filter(|r| r[3] > 0.0).collect();
        assert_eq!(drawn.iter().map(|r| r[3]).sum::<f64>(), 2.0, "{text}");
        assert!(drawn.iter().any(|r| (r[5] - 8.0).abs() < 0.1), "{text}");
        assert_eq!(*run.problem.lock().unwrap(), None);
        // The thread holds no project, and ends with the log.
        drop(run);
        until(|| (Arc::strong_count(&shared) == held).then_some(()));
        assert!(webprobe_core::util::wait_for_workers(
            |name| name == "performance-log",
            Duration::from_secs(20)
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_folder_that_is_not_there_is_reported() {
        let shared = Shared::in_memory();
        let dir = folder("missing").join("nowhere");
        let log = PerfLog {
            running: Some(start(
                dir.to_string_lossy().into_owned(),
                &shared,
                Duration::from_secs(600),
            )),
        };
        let why = until(|| log.status().and_then(Result::err));
        assert!(!why.is_empty());
        assert!(!dir.exists(), "the folder is not made");
    }
}
