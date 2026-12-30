//! The counts of the Payloads panel (#1809): how many payloads each set has
//! and how many requests the attack sends. The panel asks on every frame, so
//! they are worked out once for each change of what they depend on, and on a
//! worker thread when a set reads a file.

use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::SystemTime;

use webprobe_core::byte_text;
use webprobe_core::counted::Size;
use webprobe_core::intruder::{self, AttackType, PayloadSource, ProcessingRule};

use crate::App;

/// Shown in place of a count while a file is read.
pub const COUNTING: &str = "...";

/// One payload set, as the panel shows it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SetCount {
    /// "Payload count:", after the set's processing rules.
    pub count: String,
    /// How many payloads the source makes, before them.
    pub made: String,
    /// The type stops there ([`intruder::MAX_PAYLOADS`]).
    pub capped: bool,
    /// List items with a space or tab at an end, which the list cannot show.
    pub outer_spaces: usize,
    /// Why the set has no payloads (a file that cannot be read).
    pub error: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub sets: Vec<SetCount>,
    /// "Request count:".
    pub requests: String,
}

/// The last counts, what they were made of, and the next ones while a worker
/// makes them.
#[derive(Default)]
pub struct CountCache {
    key: Option<u64>,
    counts: Counts,
    pending: Option<Receiver<Counts>>,
}

/// Everything the counts depend on.
struct Input {
    request: String,
    kind: AttackType,
    sets: Vec<String>,
    sources: Vec<PayloadSource>,
    rules: Vec<Vec<ProcessingRule>>,
}

/// Size and time of a payload file: it is counted again when they change.
fn stamp(source: &PayloadSource) -> Option<(u64, SystemTime)> {
    let PayloadSource::RuntimeFile { path } = source else {
        return None;
    };
    let meta = std::fs::metadata(path).ok()?;
    Some((meta.len(), meta.modified().ok()?))
}

/// The counts for what the panel shows now.
pub fn counts(app: &App) -> Counts {
    let intr = &app.intr;
    let key = {
        let stamps: Vec<_> = intr.sources.iter().map(stamp).collect();
        let of = (&intr.req, intr.attack, &intr.sets, &intr.sources);
        eframe::egui::util::hash((of, &intr.rules, stamps))
    };
    let mut cache = intr.x.counts.borrow_mut();
    if cache.key != Some(key) {
        cache.key = Some(key);
        let input = Input {
            request: intr.req.clone(),
            kind: intr.attack,
            sets: intr.sets.clone(),
            sources: intr.sources.clone(),
            rules: intr.rules.clone(),
        };
        let reads_a_file = |s: &PayloadSource| matches!(s, PayloadSource::RuntimeFile { .. });
        cache.pending = None;
        if input.sources.iter().any(reads_a_file) {
            cache.counts = input.waiting();
            let (tx, rx) = std::sync::mpsc::channel();
            let shared = app.shared.clone();
            webprobe_core::util::spawn_contained("intruder_counts", move || {
                let _ = tx.send(input.count());
                shared.wake();
            });
            cache.pending = Some(rx);
        } else {
            cache.counts = input.count();
        }
    }
    match cache.pending.as_ref().map(Receiver::try_recv) {
        Some(Ok(counts)) => {
            cache.counts = counts;
            cache.pending = None;
        }
        Some(Err(TryRecvError::Disconnected)) => cache.pending = None,
        Some(Err(TryRecvError::Empty)) | None => {}
    }
    cache.counts.clone()
}

impl Input {
    fn waiting(&self) -> Counts {
        let set = SetCount {
            count: COUNTING.into(),
            made: COUNTING.into(),
            ..SetCount::default()
        };
        Counts {
            sets: vec![set; self.sources.len()],
            requests: COUNTING.into(),
        }
    }

    fn count(self) -> Counts {
        let template = intruder::Template::parse(&self.request).ok();
        let bases = template.as_ref().map_or(&[][..], |t| t.position_values());
        let mut sources = intruder::effective_sources(&self.sets, &self.sources);
        let rules_count = self
            .rules
            .iter()
            .any(|rules| intruder::rules_change_count(rules));
        let mut sets = Vec::with_capacity(sources.len());
        for (i, source) in sources.iter_mut().enumerate() {
            let counted = source.counted();
            let made = match &counted {
                Ok(Some(c)) => c.size().to_string(),
                Err(_) => "0".into(),
                Ok(None) if source.uses_position_base() => source
                    .generate_for_base(bases.get(i).map_or("", String::as_str))
                    .len()
                    .to_string(),
                Ok(None) => source.size().to_string(),
            };
            sets.push(SetCount {
                count: made.clone(),
                capped: matches!(counted, Ok(None))
                    && !matches!(source, PayloadSource::SimpleList { .. })
                    && made == intruder::MAX_PAYLOADS.to_string(),
                made,
                outer_spaces: match source {
                    PayloadSource::SimpleList { items } => {
                        let ends = [' ', '\t'];
                        let spaced = |i: &&String| i.starts_with(ends) || i.ends_with(ends);
                        items.iter().filter(spaced).count()
                    }
                    _ => 0,
                },
                error: counted.as_ref().err().map(ToString::to_string),
            });
            // The file is read once: without rules that look at the payloads
            // it counts like as many null payloads.
            if let (PayloadSource::RuntimeFile { .. }, Ok(Some(lines)), false) =
                (&*source, &counted, rules_count)
                && !bases.is_empty()
                && let Size::Of(count) = lines.size()
            {
                *source = PayloadSource::NullPayloads {
                    count,
                    indefinite: false,
                };
            }
        }
        let requests = if rules_count {
            let (after, requests) =
                intruder::processed_counts(&self.request, self.kind, &sources, &self.rules);
            for (set, n) in sets.iter_mut().zip(after) {
                if let Some(n) = n {
                    set.count = n.to_string();
                }
            }
            requests
        } else {
            intruder::request_count_fast(&self.request, self.kind, &sources).unwrap_or_else(|| {
                intruder::request_count_resolved(&self.request, self.kind, &sources)
            })
        };
        Counts { sets, requests }
    }
}

/// The largest file "Load ..." puts in a list, which is text to edit. The
/// Runtime file type reads larger ones.
const MAX_LIST_BYTES: usize = 64 << 20;

/// A list file being read for "Load ...", and the set it goes to.
pub struct ListLoad {
    set: usize,
    text: Receiver<Result<String, String>>,
}

/// Read a list file off the UI thread; [`poll_load`] adds it to the set.
pub fn load(app: &mut App, set: usize) {
    let path = app.intr.load_path.trim().to_string();
    let (tx, text) = std::sync::mpsc::channel();
    let shared = app.shared.clone();
    webprobe_core::util::spawn_contained("intruder_list", move || {
        let _ = tx.send(read_list(&path));
        shared.wake();
    });
    app.intr.x.loading = Some(ListLoad { set, text });
}

/// A list file as text for the editor. Many password lists are not UTF-8:
/// such bytes are kept, and sent, as they are in the file.
fn read_list(path: &str) -> Result<String, String> {
    let mut file = std::fs::File::open(path).map_err(|e| format!("Could not read {path}: {e}"))?;
    webprobe_core::util::read_capped(&mut file, MAX_LIST_BYTES, path)
        .map(|bytes| byte_text::from_wire(&bytes))
        .map_err(|e| format!("Could not load the list ({e}). Try the payload type Runtime file."))
}

/// Take in what [`load`] read (every frame).
pub fn poll_load(app: &mut App) {
    let Some(load) = &app.intr.x.loading else {
        return;
    };
    let (set, read) = match load.text.try_recv() {
        Err(TryRecvError::Empty) => return,
        read => (load.set, read),
    };
    app.intr.x.loading = None;
    match read {
        Ok(Ok(text)) => {
            if let Some(list) = app.intr.sets.get_mut(set) {
                if !list.is_empty() && !list.ends_with('\n') {
                    list.push('\n');
                }
                list.push_str(&text);
            }
        }
        Ok(Err(e)) => crate::feedback::toast(crate::feedback::Level::Error, e),
        Err(_) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};
    use webprobe_core::net::Shared;

    fn app(source: PayloadSource) -> App {
        let mut app = App::new(Shared::in_memory());
        app.intr.req = "GET /?a=§1§ HTTP/1.1\r\nHost: x\r\n\r\n".into();
        app.intr.attack = AttackType::Sniper;
        app.intr.sets = vec![String::new()];
        app.intr.sources = vec![source];
        app
    }

    fn numbers(to: &str) -> PayloadSource {
        PayloadSource::Numbers {
            random: false,
            from: "1".into(),
            to: to.into(),
            step: "1".into(),
            how_many: 0,
            base: intruder::NumberBase::Decimal,
            min_digits: 0,
            max_int_digits: 20,
            fraction_digits: 0,
            max_fraction_digits: 0,
        }
    }

    fn file(name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!("webprobe-{name}-{}", std::process::id()));
        std::fs::write(&path, bytes).unwrap();
        path
    }

    /// Ask as the frames of the panel do, until the worker is done.
    fn settled(app: &App) -> Counts {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let now = counts(app);
            if now.requests != COUNTING {
                return now;
            }
            assert!(Instant::now() < deadline, "the file was not counted");
            std::thread::yield_now();
        }
    }

    /// #1809: a long range is counted, not made. As a list this one would
    /// take days.
    #[test]
    fn a_long_number_range_costs_a_frame_nothing() {
        let app = app(numbers("1000000000000"));
        let start = Instant::now();
        for _ in 0..100 {
            assert_eq!(counts(&app).requests, "1000000000000");
        }
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn counts_follow_every_change() {
        let mut app = app(numbers("10"));
        assert_eq!(counts(&app).sets[0].count, "10");
        app.intr.sources[0] = PayloadSource::SimpleList { items: Vec::new() };
        app.intr.sets[0] = "a\n b\na".into();
        assert_eq!(counts(&app).sets[0].count, "3");
        assert_eq!(counts(&app).sets[0].outer_spaces, 1);
        app.intr.sets[0] = "a\nbb\na".into();
        assert_eq!(counts(&app).sets[0].outer_spaces, 0);
        app.intr.rules = vec![vec![ProcessingRule::new(intruder::Processor::MakeUnique {
            max: 0,
        })]];
        let unique = counts(&app);
        assert_eq!(
            (unique.sets[0].count.as_str(), unique.sets[0].made.as_str()),
            ("2", "3")
        );
        assert_eq!(unique.requests, "2");
        app.intr.req = app.intr.req.replace("Host: x", "Host: §x§");
        assert_eq!(counts(&app).requests, "4");
        app.intr.attack = AttackType::BatteringRam;
        assert_eq!(counts(&app).requests, "2");
    }

    /// The file is read on a worker, once, and again when it changes.
    #[test]
    fn a_payload_file_is_counted_off_the_ui_thread() {
        let path = file("runtime", b"one\ntwo\n\ncaf\xe9\n");
        let source = |path: &std::path::Path| PayloadSource::RuntimeFile {
            path: path.to_string_lossy().into_owned(),
        };
        let mut app = app(source(&path));
        // A quick worker may have answered before the first call returns.
        let first = counts(&app).requests;
        assert!(first == COUNTING || first == "4", "{first}");
        assert_eq!(settled(&app).requests, "4");
        assert!(app.intr.x.counts.borrow().pending.is_none());
        std::fs::write(&path, b"one\ntwo\nthree\nfour\nfive\n").unwrap();
        assert_eq!(settled(&app).sets[0].count, "5");
        std::fs::remove_file(&path).unwrap();
        app.intr.sources[0] = source(std::path::Path::new("/no/such/list"));
        let missing = settled(&app).sets[0].error.clone().unwrap();
        assert!(missing.contains("/no/such/list"), "{missing}");
    }

    #[test]
    fn load_takes_a_list_that_is_not_utf8() {
        let path = file("load", b"admin\ncaf\xe9\n");
        let mut app = app(PayloadSource::SimpleList { items: Vec::new() });
        app.intr.sets[0] = "first".into();
        app.intr.load_path = path.to_string_lossy().into_owned();
        load(&mut app, 0);
        let deadline = Instant::now() + Duration::from_secs(10);
        while app.intr.x.loading.is_some() {
            assert!(Instant::now() < deadline, "the list was not loaded");
            poll_load(&mut app);
            std::thread::yield_now();
        }
        std::fs::remove_file(&path).unwrap();
        assert_eq!(
            byte_text::to_bytes(&app.intr.sets[0]).as_ref(),
            b"first\nadmin\ncaf\xe9\n"
        );
    }
}
