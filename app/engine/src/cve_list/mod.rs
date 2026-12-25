//! Known vulnerabilities of the software a site names (#2090): the CVE
//! List, downloaded when the user asks, kept as a small index of the
//! products [`crate::tech_detect`] names, and looked up on this machine.
//!
//! Nothing about a target leaves the machine: the only requests this makes
//! are for a whole list, the CVE List or CISA's of the CVEs that are
//! exploited ([`exploited`]), and only [`update`] makes them. The archive is read
//! while it arrives and never written to disk; the index takes its place
//! when all of it was read.
//!
//! An answer is one of [`Lookup`]'s, which keep "no known vulnerability"
//! apart from "not looked up". Even the first says only that no record names
//! the version: a third of the records name no product at all.

mod archive;
pub mod exploited;
pub mod products;
pub mod record;
pub mod version;

use std::collections::BTreeMap;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};

use serde::{Deserialize, Serialize};
use webprobe_support::curl;
use webprobe_support::sync::{Mutex, RwLock};

use products::PRODUCTS;
use version::{Affected, Status, Version};

pub use archive::ArchiveError;
pub use exploited::Exploited;

/// The licence of the CVE List and MITRE's copyright designation, as
/// cve.org's Terms of Use have them (read on 2026-12-25). They go with every
/// copy: the index holds them, and the program shows them with the source.
pub const NOTICE: &str = include_str!("notice.txt");
/// What the data is and where it comes from.
pub const SOURCE: &str = "CVE List V5, https://github.com/CVEProject/cvelistV5";
/// The one line of the notice for places with little room.
pub const COPYRIGHT: &str = "Copyright © 1999-2026, The MITRE Corporation";

/// The form of the index file. One of another form is not read.
const FORMAT: u32 = 1;
/// The longest record on 2026-12-25 had 2.4 MB.
const MAX_RECORD: u64 = 32 << 20;
/// The archive had 712 MB on 2026-12-25.
const MAX_DOWNLOAD: curl::Limit = curl::Limit {
    bytes: 4 << 30,
    seconds: 2 * 3600,
};

/// A CVE and what it says of one product.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Cve {
    id: String,
    affected: Vec<Affected>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Records {
    cves: Vec<Cve>,
    /// Entries whose versions were not understood.
    #[serde(default)]
    not_understood: u32,
}

/// The CVEs of the products in [`PRODUCTS`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Index {
    format: u32,
    source: String,
    notice: String,
    /// When the list was made (RFC 3339, UTC), if the archive says.
    date: Option<String>,
    /// How many records the archive had.
    records: u64,
    /// How many of them name no product, so that nobody can tell from their
    /// fields what they are about.
    #[serde(default)]
    unnamed: u64,
    /// How many that may be about these products could not be read.
    #[serde(default)]
    unreadable: u64,
    /// By technology. One that had no record is there and empty: a product
    /// that was added to the table since is not in it.
    products: BTreeMap<String, Records>,
    /// CISA's list beside it, when the user has that too. It has a file of
    /// its own.
    #[serde(skip)]
    exploited: Option<Arc<Exploited>>,
}

/// What the list says of a technology and version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lookup {
    /// The CVEs whose records name this version as affected: those on CISA's
    /// list of exploited ones, then the others, each the newest first. Empty: no record does, which is not "no vulnerability".
    Known(Vec<String>),
    /// The list was not downloaded.
    NoData,
    /// The technology is not in the table, or not yet in this index.
    NotLookedUp,
    /// The site did not say which version it is.
    NoVersion,
    /// Too few numbers to compare, or a pre-release.
    TooVague,
}

impl Lookup {
    /// One line on it, for a list of technologies.
    pub fn text(&self, index: Option<&Index>) -> String {
        match self {
            Lookup::Known(cves) => {
                let of = index.map_or_else(String::new, |i| format!(" ({})", i.age_text()));
                match cves.len() {
                    0 => {
                        let unnamed = index.map_or_else(String::new, Index::unnamed_text);
                        format!(
                            "No record of the CVE List names this version as affected{of}{unnamed}"
                        )
                    }
                    n => {
                        let (shown, more) = shorten(cves, 20);
                        let count = webprobe_support::util::plurals(format!("{n} known CVE(s)"));
                        let exploited = index.map_or_else(String::new, |i| i.exploited_text(cves));
                        format!("{count}{of}: {}{more}{exploited}", shown.join(", "))
                    }
                }
            }
            Lookup::NoData => "Known vulnerabilities: the CVE List is not downloaded".into(),
            Lookup::NotLookedUp => "Known vulnerabilities: not looked up for this product".into(),
            Lookup::NoVersion => "Known vulnerabilities: the version is not shown".into(),
            Lookup::TooVague => "Known vulnerabilities: the version shown is too vague".into(),
        }
    }

    /// The same for a program.
    pub fn json(&self, index: Option<&Index>) -> serde_json::Value {
        let state = match self {
            Lookup::Known(_) => "looked_up",
            Lookup::NoData => "no_data",
            Lookup::NotLookedUp => "not_looked_up",
            Lookup::NoVersion => "no_version",
            Lookup::TooVague => "version_too_vague",
        };
        match self {
            Lookup::Known(cves) => serde_json::json!({
                "state": state,
                "cves": cves,
                "cve_list_date": index.and_then(|i| i.date.clone()),
                "records_without_a_product": index.map(|i| i.unnamed),
                // Null without CISA's list.
                "exploited": index.and_then(|i| i.exploited_among(cves)).map(BTreeMap::from_iter),
                "exploited_list_date": index.and_then(|i| i.exploited()).and_then(Exploited::date),
            }),
            _ => serde_json::json!({ "state": state }),
        }
    }
}

/// The first `most` of `cves`, and how to say that there are more.
pub fn shorten(cves: &[String], most: usize) -> (&[String], String) {
    match cves.len().checked_sub(most) {
        Some(more) if more > 0 => (&cves[..most], format!(" and {more} more")),
        _ => (cves, String::new()),
    }
}

/// The year and number of a CVE, to sort them.
fn number(id: &str) -> (u32, u64) {
    let mut parts = id.split('-').skip(1);
    let year = parts.next().and_then(|y| y.parse().ok()).unwrap_or(0);
    (year, parts.next().and_then(|n| n.parse().ok()).unwrap_or(0))
}

/// Look `tech` up, a name of [`crate::tech_detect`], in the version the site
/// shows.
pub fn lookup(index: Option<&Index>, tech: &str, version: Option<&str>) -> Lookup {
    let Some(product) = products::product(tech) else {
        return Lookup::NotLookedUp;
    };
    let Some(shown) = version else {
        return Lookup::NoVersion;
    };
    let version = Version::parse(shown).filter(|v| v.is_whole(product.parts));
    let Some(version) = version else {
        return Lookup::TooVague;
    };
    let Some(index) = index else {
        return Lookup::NoData;
    };
    let Some(records) = index.products.get(tech) else {
        return Lookup::NotLookedUp;
    };
    let affects = |cve: &&Cve| {
        let mut said = cve.affected.iter().map(|a| a.status(&version));
        said.any(|status| status == Status::Affected)
    };
    let mut cves: Vec<String> = (records.cves.iter().filter(affects))
        .map(|cve| cve.id.clone())
        .collect();
    let exploited = |id: &str| index.exploited().is_some_and(|e| e.since(id).is_some());
    cves.sort_by_key(|id| std::cmp::Reverse((exploited(id), number(id))));
    Lookup::Known(cves)
}

impl crate::tech_detect::Tech {
    /// What the CVE List says of it.
    pub fn known(&self, index: Option<&Index>) -> Lookup {
        lookup(index, &self.name, self.version.as_deref())
    }

    /// It and [`Self::known`], for a program.
    pub fn with_known(&self, index: Option<&Index>) -> serde_json::Value {
        let mut out = serde_json::json!(self);
        out["known_vulnerabilities"] = self.known(index).json(index);
        out
    }
}

impl Index {
    fn empty() -> Index {
        Index {
            format: FORMAT,
            source: SOURCE.into(),
            notice: NOTICE.into(),
            date: None,
            records: 0,
            unnamed: 0,
            unreadable: 0,
            products: (PRODUCTS.iter())
                .map(|p| (p.tech.to_string(), Records::default()))
                .collect(),
            exploited: None,
        }
    }

    /// Read an archive of the CVE List, as it is published or the zip in it.
    /// `job` counts along, and ends it when it is stopped.
    pub fn build(archive: impl Read, job: &Job) -> Result<Index, UpdateError> {
        let mut index = Index::empty();
        let mut input = BufReader::with_capacity(1 << 18, Watched { archive, job });
        let mut bytes = Vec::new();
        let walked = archive::walk(&mut input, &mut |name, entry| {
            let file = name.rsplit('/').next().unwrap_or(name);
            let is_record = file.starts_with("CVE-") && file.ends_with(".json");
            if !is_record && file != "delta.json" {
                return Ok(());
            }
            bytes.clear();
            entry.take(MAX_RECORD).read_to_end(&mut bytes)?;
            if !is_record {
                index.date = index.date.take().or_else(|| fetch_time(&bytes));
                return Ok(());
            }
            index.records += 1;
            job.records.store(index.records, Ordering::Relaxed);
            if !record::may_matter(&bytes) {
                index.unnamed += u64::from(record::names_no_product(&bytes));
                return Ok(());
            }
            match record::read(&bytes) {
                Ok(Some(found)) => index.add(found),
                Ok(None) => {}
                Err(e) => {
                    index.unreadable += 1;
                    tracing::debug!(target: "webprobe", event_code = "cve_list.record", name = %name, error = %e, "CVE record not read");
                }
            }
            Ok(())
        });
        if job.is_stopped() {
            return Err(UpdateError::Stopped);
        }
        walked?;
        let named: usize = index.products.values().map(|r| r.cves.len()).sum();
        if named == 0 {
            return Err(UpdateError::NotTheList {
                records: index.records,
                broken: index.unreadable,
            });
        }
        Ok(index)
    }

    fn add(&mut self, found: record::Found) {
        for (tech, count) in found.not_understood {
            if let Some(records) = self.products.get_mut(tech) {
                records.not_understood += count;
            }
        }
        for (tech, affected) in found.products {
            if let Some(records) = self.products.get_mut(tech) {
                records.cves.push(Cve {
                    id: found.id.clone(),
                    affected,
                });
            }
        }
    }

    /// "data of 2026-12-25, 3 days old".
    pub fn age_text(&self) -> String {
        age_text(self.date())
    }

    /// CISA's list, when the user has it.
    pub fn exploited(&self) -> Option<&Exploited> {
        self.exploited.as_deref()
    }

    /// The same with `exploited` beside it.
    pub fn with_exploited(mut self, exploited: Option<Arc<Exploited>>) -> Index {
        self.exploited = exploited;
        self
    }

    /// Those of `cves` on CISA's list, each with the day it was added; `None`
    /// without the list.
    pub fn exploited_among<'a>(&'a self, cves: &'a [String]) -> Option<Vec<(&'a str, &'a str)>> {
        let list = self.exploited()?;
        let on_it = |id: &'a String| Some((id.as_str(), list.since(id)?));
        Some(cves.iter().filter_map(on_it).collect())
    }

    fn exploited_text(&self, cves: &[String]) -> String {
        let (Some(list), Some(among)) = (self.exploited(), self.exploited_among(cves)) else {
            return String::new();
        };
        let ids: Vec<&str> = among.iter().map(|(id, _)| *id).collect();
        let which = if ids.is_empty() {
            "none".to_string()
        } else {
            ids.join(", ")
        };
        format!(
            "; on CISA's list of exploited CVEs ({}): {which}",
            list.age_text()
        )
    }

    /// What is in it, for a status line.
    pub fn summary(&self) -> String {
        let cves: usize = self.products.values().map(|r| r.cves.len()).sum();
        let unreadable = match self.unreadable {
            0 => String::new(),
            n => format!("; {n} could not be read"),
        };
        format!(
            "{cves} CVEs of {} products, from {} records; {}{}{unreadable}",
            self.products.len(),
            self.records,
            self.age_text(),
            self.unnamed_text(),
        )
    }

    /// What the list cannot answer, beside an answer that found nothing.
    fn unnamed_text(&self) -> String {
        if self.unnamed == 0 {
            return String::new();
        }
        format!(
            "; {} of its {} records, most of the older ones, name no product and are not looked at",
            self.unnamed, self.records
        )
    }

    pub fn unnamed(&self) -> u64 {
        self.unnamed
    }

    pub fn unreadable(&self) -> u64 {
        self.unreadable
    }

    /// The products with the CVEs each has and the entries of records that
    /// were not understood.
    pub fn products(&self) -> impl Iterator<Item = (&str, usize, u32)> {
        let products = self.products.iter();
        products.map(|(tech, r)| (tech.as_str(), r.cves.len(), r.not_understood))
    }

    pub fn date(&self) -> Option<&str> {
        self.date.as_deref()
    }

    pub fn records(&self) -> u64 {
        self.records
    }
}

/// How many days old data of `date` is at `now` (Unix seconds).
fn age_days(date: &str, now: u64) -> Option<u64> {
    let day = date.get(..10)?;
    let made = crate::log_expr::parse_utc(&format!("{day} 00:00:00"))?;
    Some(now.saturating_sub(made) / 86_400)
}

fn age_text(date: Option<&str>) -> String {
    let now = webprobe_support::util::now_secs();
    match date.and_then(|d| Some((d.get(..10)?, age_days(d, now)?))) {
        Some((day, 0)) => format!("data of {day}, of today"),
        Some((day, 1)) => format!("data of {day}, 1 day old"),
        Some((day, n)) => format!("data of {day}, {n} days old"),
        None => "data of an unknown date".into(),
    }
}

/// `time` when it is only a date and time: it is shown as it is.
fn plain_time(time: String) -> Option<String> {
    let plain = |c: char| c.is_ascii_digit() || "-:.TZ".contains(c);
    (time.len() <= 40 && time.chars().all(plain)).then_some(time)
}

fn fetch_time(delta: &[u8]) -> Option<String> {
    #[derive(Deserialize)]
    struct Delta {
        #[serde(rename = "fetchTime")]
        time: String,
    }
    let delta: Delta = serde_json::from_slice(delta).ok()?;
    plain_time(delta.time)
}

#[derive(Debug, thiserror::Error)]
pub enum IndexError {
    #[error("{0}")]
    Io(#[from] std::io::Error),
    #[error("it is damaged: {0}")]
    Json(#[from] serde_json::Error),
    #[error("it was made by another version of WebProbe; update it")]
    Format,
}

#[derive(Debug, thiserror::Error)]
pub enum UpdateError {
    #[error("stopped; the data there was is kept")]
    Stopped,
    #[error("an update is already running")]
    Running,
    #[error("{0}")]
    Archive(#[from] ArchiveError),
    #[error("the download failed: {0}")]
    Download(#[from] curl::CurlError),
    #[error("{0} cannot be opened: {1}")]
    Open(String, std::io::Error),
    #[error("the data cannot be read: {0}")]
    Read(std::io::Error),
    #[error("the data cannot be kept: {0}")]
    Index(#[from] IndexError),
    #[error("this is not CISA's list of exploited CVEs, or not all of it: {0}")]
    NotExploited(String),
    #[error(
        "this is not the CVE List: none of its {records} records is about a product that is looked up ({broken} were not understood)"
    )]
    NotTheList { records: u64, broken: u64 },
}

/// Where the list comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    /// Today's archive from GitHub, or yesterday's when today's is not there.
    Download,
    /// CISA's list of exploited CVEs, from cisa.gov.
    DownloadExploited,
    /// Either of the two on this machine, for one without a network: the
    /// archive of the CVE List or CISA's JSON file.
    File(PathBuf),
}

/// What an update read.
enum Data {
    List(Index),
    Exploited(Exploited),
}

/// What an update put in place.
pub struct Updated {
    pub summary: String,
    /// The source and its terms in one line.
    pub credit: String,
}

/// An update that runs: what it has read so far, and a way to stop it.
#[derive(Default)]
pub struct Job {
    stopped: AtomicBool,
    read: AtomicU64,
    /// The size of the archive when it is known.
    size: AtomicU64,
    records: AtomicU64,
    /// Ended when the job is stopped: a read that waits for the network does
    /// not look at `stopped`.
    download: Mutex<Option<curl::Ender>>,
}

impl Job {
    pub fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        if let Some(download) = &*self.download.lock() {
            download.end();
        }
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    /// "312 MB of 712 MB read, 201,000 records".
    pub fn progress(&self) -> String {
        let mb = |bytes: u64| bytes / 1_000_000;
        let read = self.read.load(Ordering::Relaxed);
        let of = match self.size.load(Ordering::Relaxed) {
            0 => String::new(),
            size => format!(" of {}", mb(size)),
        };
        let records = match self.records.load(Ordering::Relaxed) {
            0 => String::new(),
            n => format!(", {n} records"),
        };
        format!("{}{of} MB read{records}", mb(read))
    }

    fn follow(&self, download: Option<curl::Ender>) {
        let mut slot = self.download.lock();
        // Stopped before there was something to end.
        if let (true, Some(download)) = (self.is_stopped(), &download) {
            download.end();
        }
        *slot = download;
    }
}

struct Watched<'a, R> {
    archive: R,
    job: &'a Job,
}

impl<R: Read> Read for Watched<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.job.is_stopped() {
            return Err(std::io::Error::other("stopped"));
        }
        let n = self.archive.read(buf)?;
        self.job.read.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
}

/// The archive of the day `days` before `now`: one is published each day at
/// midnight UTC, under an address with its date.
fn address(now: u64, days: u64) -> String {
    let time = crate::log_expr::rfc3339(now.saturating_sub(days * 86_400));
    let day = &time[..10];
    format!(
        "https://github.com/CVEProject/cvelistV5/releases/download/cve_{day}_0000Z/{day}_all_CVEs_at_midnight.zip.zip"
    )
}

fn from_source(source: &Source, job: &Job) -> Result<Data, UpdateError> {
    match source {
        Source::File(path) => from_file(path, job),
        Source::Download => {
            let now = webprobe_support::util::now_secs();
            downloaded(job, |days| curl::stream(&address(now, days), MAX_DOWNLOAD)).map(Data::List)
        }
        Source::DownloadExploited => {
            let stream = curl::stream(exploited::URL, exploited::MAX_DOWNLOAD)?;
            downloaded_exploited(job, stream).map(Data::Exploited)
        }
    }
}

/// A zip is the CVE List, a JSON object CISA's list.
fn from_file(path: &Path, job: &Job) -> Result<Data, UpdateError> {
    let open = |e| UpdateError::Open(path.display().to_string(), e);
    let mut file = std::fs::File::open(path).map_err(open)?;
    let size = file.metadata().map_or(0, |m| m.len());
    job.size.store(size, Ordering::Relaxed);
    let mut start = Vec::new();
    (&mut file).take(64).read_to_end(&mut start).map_err(open)?;
    let text = start.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&start);
    let is_json = text.trim_ascii_start().starts_with(b"{");
    let whole = std::io::Cursor::new(start).chain(file);
    if is_json {
        Exploited::read_from(whole, job).map(Data::Exploited)
    } else {
        Index::build(whole, job).map(Data::List)
    }
}

/// Read a download, which ends when `job` is stopped. What curl says comes
/// second: it is the reason for data that ends too early.
fn followed<T>(
    job: &Job,
    mut stream: curl::Stream,
    read: impl FnOnce(&mut curl::Stream, &Job) -> Result<T, UpdateError>,
) -> (Result<T, UpdateError>, Result<(), curl::CurlError>) {
    job.follow(Some(stream.ender()));
    let read = read(&mut stream, job);
    let finished = stream.finish();
    job.follow(None);
    if job.is_stopped() {
        return (Err(UpdateError::Stopped), Ok(()));
    }
    (read, finished)
}

fn downloaded_exploited(job: &Job, stream: curl::Stream) -> Result<Exploited, UpdateError> {
    let (read, finished) = followed(job, stream, |s, job| Exploited::read_from(s, job));
    finished?;
    read
}

/// Read the first archive there is, today's or yesterday's.
fn downloaded(
    job: &Job,
    open: impl Fn(u64) -> Result<curl::Stream, curl::CurlError>,
) -> Result<Index, UpdateError> {
    let mut days = 0;
    loop {
        let stream = open(days)?;
        let (built, finished) = followed(job, stream, |s, job| Index::build(s, job));
        match finished {
            Err(e) if days == 0 && e.is_not_found() => days = 1,
            Err(e) => return Err(e.into()),
            Ok(()) => return built,
        }
    }
}

/// The update that runs in this process.
static RUNNING: Mutex<Option<Arc<Job>>> = Mutex::new(None);

pub fn running() -> Option<Arc<Job>> {
    RUNNING.lock().clone()
}

/// Read the list from `source` and put what is kept of it in the place of
/// what there is. Returns when it is done; [`running`] has the job meanwhile, to
/// show it and to stop it. Anything that goes wrong leaves the old data.
pub fn update(source: &Source, stop: Option<&AtomicBool>) -> Result<Updated, UpdateError> {
    let job = Arc::new(Job::default());
    {
        let mut running = RUNNING.lock();
        if running.is_some() {
            return Err(UpdateError::Running);
        }
        *running = Some(job.clone());
    }
    struct Done;
    impl Drop for Done {
        fn drop(&mut self) {
            *RUNNING.lock() = None;
        }
    }
    let _done = Done;
    let updated = match stopped_by(stop, &job, || from_source(source, &job))? {
        Data::List(index) => {
            write(&index, &path())?;
            Updated {
                summary: index.summary(),
                credit: format!("{SOURCE}. {COPYRIGHT}"),
            }
        }
        Data::Exploited(list) => {
            write(&list, &exploited_path())?;
            Updated {
                summary: list.summary(),
                credit: exploited::SOURCE.into(),
            }
        }
    };
    *INSTALLED.write() = Installed {
        used: true,
        ..Installed::NEW
    };
    Ok(updated)
}

/// Do `work`, and stop `job` when `stop` is set meanwhile: a caller's own
/// flag, of an agent's task.
fn stopped_by<T>(stop: Option<&AtomicBool>, job: &Job, work: impl FnOnce() -> T) -> T {
    /// Set also when `work` panics: the scope waits for its thread.
    struct Over<'a>(&'a AtomicBool);
    impl Drop for Over<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    let Some(stop) = stop else { return work() };
    let over = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let _over = Over(&over);
        scope.spawn(|| {
            while !over.load(Ordering::SeqCst) {
                if stop.load(Ordering::SeqCst) {
                    return job.stop();
                }
                std::thread::park_timeout(Duration::from_millis(100));
            }
        });
        work()
    })
}

/// Where the index is kept.
pub fn path() -> PathBuf {
    let data = webprobe_support::paths::Lookup::process().data_dir();
    data.join("cve-list").join("index.json")
}

/// Where CISA's list is kept.
fn exploited_path() -> PathBuf {
    path().with_file_name("exploited.json")
}

fn write(data: &impl Serialize, path: &Path) -> Result<(), IndexError> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    webprobe_support::files::write_atomic(path, &serde_json::to_vec(data)?)?;
    Ok(())
}

/// What [`write`] keeps, with the form it has.
trait Kept: serde::de::DeserializeOwned {
    /// What it is, to say that it cannot be used.
    const NAME: &str;
    fn format(&self) -> u32;
}

impl Kept for Index {
    const NAME: &str = "The index of the CVE List";
    fn format(&self) -> u32 {
        self.format
    }
}

impl Kept for Exploited {
    const NAME: &str = "CISA's list of exploited CVEs";
    fn format(&self) -> u32 {
        self.format
    }
}

fn read<T: Kept>(path: &Path) -> Result<T, IndexError> {
    let data: T = serde_json::from_slice(&std::fs::read(path)?)?;
    if data.format() != FORMAT {
        return Err(IndexError::Format);
    }
    Ok(data)
}

/// A file as it was last seen: what is in it, or why that cannot be used.
struct Held<T> {
    seen: Option<SystemTime>,
    data: Option<Arc<T>>,
    problem: Option<String>,
}

impl<T: Kept> Held<T> {
    const NEW: Held<T> = Held {
        seen: None,
        data: None,
        problem: None,
    };

    /// Read the file if it is another one now, and say whether it was.
    fn look(&mut self, path: &Path) -> bool {
        let seen = modified(path);
        if seen == self.seen {
            return false;
        }
        (self.data, self.problem) = match seen.map(|_| read(path)) {
            None => (None, None),
            Some(Ok(data)) => (Some(Arc::new(data)), None),
            Some(Err(e)) => (None, Some(format!("{} cannot be used: {e}", T::NAME))),
        };
        self.seen = seen;
        true
    }

    fn answer(&self) -> Result<Arc<T>, Option<String>> {
        self.data.clone().ok_or_else(|| self.problem.clone())
    }
}

struct Installed {
    /// Whether this process looks at the user's index at all.
    used: bool,
    looked: Option<Instant>,
    /// With `exploited` in it.
    index: Held<Index>,
    exploited: Held<Exploited>,
}

impl Installed {
    const NEW: Installed = Installed {
        used: false,
        looked: None,
        index: Held::NEW,
        exploited: Held::NEW,
    };

    fn look(&mut self) {
        let index_is_new = self.index.look(&path());
        let list_is_new = self.exploited.look(&exploited_path());
        if (index_is_new || list_is_new)
            && let Some(index) = &mut self.index.data
        {
            let with = (**index).clone();
            *index = Arc::new(with.with_exploited(self.exploited.data.clone()));
        }
        self.looked = Some(Instant::now());
    }
}

static INSTALLED: RwLock<Installed> = RwLock::new(Installed::NEW);

/// How often the file is looked at again: another WebProbe may have updated
/// it.
const LOOK_AGAIN: Duration = Duration::from_secs(10);

fn modified(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

/// Use the index in the user's data folder from now on. A program calls it
/// when it starts; a test does not, and sees none.
pub fn use_installed() {
    INSTALLED.write().used = true;
}

/// The index there is, with CISA's list if there is one, or why there is none
/// to use.
pub fn installed() -> Result<Arc<Index>, Option<String>> {
    from_installed(|i| i.index.answer())
}

/// CISA's list there is, also without an index.
pub fn installed_exploited() -> Result<Arc<Exploited>, Option<String>> {
    from_installed(|i| i.exploited.answer())
}

fn from_installed<T>(
    answer: impl Fn(&Installed) -> Result<T, Option<String>>,
) -> Result<T, Option<String>> {
    let is_new = |i: &Installed| i.looked.is_some_and(|at| at.elapsed() < LOOK_AGAIN);
    {
        let installed = INSTALLED.read();
        if !installed.used {
            return Err(None);
        }
        if is_new(&installed) {
            return answer(&installed);
        }
    }
    let mut installed = INSTALLED.write();
    if !is_new(&installed) {
        installed.look();
    }
    answer(&installed)
}

/// Whether the index is there, how old it is, or how to get it.
pub fn status_text() -> String {
    match installed() {
        Ok(index) => index.summary(),
        Err(Some(problem)) => problem,
        Err(None) => "The CVE List is not downloaded".into(),
    }
}

/// The same for CISA's list.
pub fn exploited_status_text() -> String {
    match installed_exploited() {
        Ok(list) => list.summary(),
        Err(Some(problem)) => problem,
        Err(None) => "CISA's list of exploited CVEs is not downloaded".into(),
    }
}

#[cfg(test)]
mod tests;
