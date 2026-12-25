//! Times on screen, in the formats Burp writes them and in the machine's
//! local time (#2176). Below `ui`, so tool modules can format a time without
//! depending on the UI module.
//!
//! The offset is the one in force at the moment shown, so a time in summer
//! and one in winter each read as a clock on the wall did then. When the
//! zone cannot be read the time is UTC and says so. Exported files do not
//! use these functions: each of them says its own zone.

#[cfg(test)]
use std::cell::Cell;
#[cfg(not(test))]
use std::time::{Duration, Instant};

/// What follows a time that could not be put into local time.
const UTC_MARK: &str = " UTC";

/// Whether the machine says which zone it is in. Looked up once: a time is
/// formatted for every row of a table.
#[cfg(not(test))]
fn zone_known() -> bool {
    static KNOWN: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *KNOWN.get_or_init(|| {
        // On Unix the zone is `TZ`, else the file the system links to its
        // zone. Without either the library answers UTC, which would then
        // look like a local time. Windows always has a zone.
        cfg!(not(unix))
            || std::env::var_os("TZ").is_some_and(|tz| !tz.is_empty())
            || std::path::Path::new("/etc/localtime").exists()
    })
}

/// The machine's offset from UTC at `ts`, in seconds east. None for a
/// moment the zone has no single answer for.
#[cfg(any(not(test), unix))]
fn system_offset(ts: u64) -> Option<i32> {
    use chrono::{Offset, TimeZone};
    let at = chrono::Local
        .timestamp_opt(i64::try_from(ts).ok()?, 0)
        .single()?;
    Some(at.offset().fix().local_minus_utc())
}

/// The offset of the quarter of an hour last asked for, and when it was
/// read. Zones change their offset on a quarter at the finest, and the rows
/// of a table are close in time, so most rows find theirs here.
#[cfg(not(test))]
fn offset_at(ts: u64) -> Option<i32> {
    const KEPT_FOR: Duration = Duration::from_secs(5);
    static LAST: webprobe_core::sync::Mutex<Option<(u64, Option<i32>, Instant)>> =
        webprobe_core::sync::Mutex::new(None);
    if !zone_known() {
        return None;
    }
    let quarter = ts / 900;
    let mut last = LAST.lock();
    if let Some((of, offset, read)) = *last
        && of == quarter
        && read.elapsed() < KEPT_FOR
    {
        return offset;
    }
    let offset = system_offset(ts);
    *last = Some((quarter, offset, Instant::now()));
    offset
}

#[cfg(test)]
thread_local! {
    /// The offset tests format with: UTC unless a test sets another one, so
    /// a test gives the same text on every machine.
    static TEST_OFFSET: Cell<Option<i32>> = const { Cell::new(Some(0)) };
}

#[cfg(test)]
fn offset_at(_ts: u64) -> Option<i32> {
    TEST_OFFSET.get()
}

/// Format in tests as a machine with this offset would, or with None as one
/// whose zone cannot be read.
#[cfg(test)]
pub(crate) fn with_offset<T>(offset: Option<i32>, run: impl FnOnce() -> T) -> T {
    let before = TEST_OFFSET.replace(offset);
    let out = run();
    TEST_OFFSET.set(before);
    out
}

/// `ts` as the wall clock showed it, and what to write after it: nothing
/// for a local time, [`UTC_MARK`] where the zone is not known.
fn local(ts: u64) -> Option<(time::OffsetDateTime, &'static str)> {
    let utc = time::OffsetDateTime::from_unix_timestamp(i64::try_from(ts).ok()?).ok()?;
    let offset = offset_at(ts).and_then(|s| time::UtcOffset::from_whole_seconds(s).ok());
    Some(match offset {
        Some(offset) => (utc.to_offset(offset), ""),
        None => (utc, UTC_MARK),
    })
}

/// The time of day of a unix timestamp, for Burp's "Time requested" column
/// (build 52685 burp.Zxwu line 52).
pub(crate) fn time_of_day(ts: u64) -> String {
    match local(ts) {
        Some((t, mark)) => {
            format!("{:02}:{:02}:{:02}{mark}", t.hour(), t.minute(), t.second())
        }
        None => {
            let s = ts % 86_400;
            format!(
                "{:02}:{:02}:{:02}{UTC_MARK}",
                s / 3600,
                (s % 3600) / 60,
                s % 60
            )
        }
    }
}

/// Hours and minutes, for the clock in the status bar.
pub(crate) fn clock(ts: u64) -> String {
    match local(ts) {
        Some((t, mark)) => format!("{:02}:{:02}{mark}", t.hour(), t.minute()),
        None => time_of_day(ts),
    }
}

/// A time for a table on screen, in the user's format (Settings >
/// Appearance); Burp's by default.
pub(crate) fn display_time(ts: u64) -> String {
    format_time(ts, crate::ui_prefs::with(|p| p.tables.time_format))
}

/// A time in one of the table formats.
pub(crate) fn format_time(ts: u64, format: crate::ui_prefs::TimeFormat) -> String {
    use crate::ui_prefs::TimeFormat;
    let Some((t, mark)) = local(ts) else {
        return time_of_day(ts);
    };
    match format {
        TimeFormat::Burp => history_time(ts),
        TimeFormat::TimeOnly => time_of_day(ts),
        TimeFormat::Iso => format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}{mark}",
            t.year(),
            u8::from(t.month()),
            t.day(),
            t.hour(),
            t.minute(),
            t.second()
        ),
        TimeFormat::TwelveHour => {
            let h = match t.hour() % 12 {
                0 => 12,
                h => h,
            };
            let ampm = if t.hour() < 12 { "AM" } else { "PM" };
            format!(
                "{:02}:{:02}:{:02} {ampm} {} {} {}{mark}",
                h,
                t.minute(),
                t.second(),
                t.day(),
                MONTHS[(u8::from(t.month()) - 1) as usize],
                t.year()
            )
        }
    }
}

/// A moment in UTC, saying so: `2026-12-25 12:00:00 UTC`. For what does not
/// depend on the machine, such as a number read as a Unix time.
pub(crate) fn utc_iso(ts: u64) -> String {
    let at = i64::try_from(ts).ok();
    match at.and_then(|s| time::OffsetDateTime::from_unix_timestamp(s).ok()) {
        Some(t) => format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}{UTC_MARK}",
            t.year(),
            u8::from(t.month()),
            t.day(),
            t.hour(),
            t.minute(),
            t.second()
        ),
        None => ts.to_string(),
    }
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Burp's Time column ("22:05:18 15 Nov 2026").
pub(crate) fn history_time(ts: u64) -> String {
    match local(ts) {
        Some((t, mark)) => format!(
            "{:02}:{:02}:{:02} {} {} {}{mark}",
            t.hour(),
            t.minute(),
            t.second(),
            t.day(),
            MONTHS[(u8::from(t.month()) - 1) as usize],
            t.year()
        ),
        None => time_of_day(ts),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2026-11-15 22:05:18 UTC.
    const TS: u64 = 1_763_244_318;

    #[test]
    fn the_default_display_time_is_burps() {
        // No ui.json in tests: the Burp format.
        assert_eq!(display_time(TS), history_time(TS));
        assert_eq!(history_time(TS), "22:05:18 15 Nov 2025");
    }

    #[test]
    fn every_time_format_writes_the_same_moment() {
        use crate::ui_prefs::TimeFormat;
        assert_eq!(format_time(TS, TimeFormat::Burp), "22:05:18 15 Nov 2025");
        assert_eq!(format_time(TS, TimeFormat::Iso), "2025-11-15 22:05:18");
        assert_eq!(
            format_time(TS, TimeFormat::TwelveHour),
            "10:05:18 PM 15 Nov 2025"
        );
        assert_eq!(format_time(TS, TimeFormat::TimeOnly), "22:05:18");
        // Midnight and noon on a 12-hour clock.
        let midnight = TS - (22 * 3600 + 5 * 60 + 18);
        assert!(format_time(midnight, TimeFormat::TwelveHour).starts_with("12:00:00 AM"));
        assert!(
            format_time(midnight + 12 * 3600, TimeFormat::TwelveHour).starts_with("12:00:00 PM")
        );
    }

    /// A day in winter and one in summer, 12:00:00 UTC each.
    const WINTER: u64 = 1_768_478_400; // 2026-01-15
    #[cfg(unix)]
    const SUMMER: u64 = 1_784_116_800; // 2026-07-15

    #[test]
    fn a_time_is_written_with_the_offset_it_is_given() {
        use crate::ui_prefs::TimeFormat;
        // Two hours east: the evening is already the next day.
        with_offset(Some(7200), || {
            assert_eq!(time_of_day(TS), "00:05:18");
            assert_eq!(history_time(TS), "00:05:18 16 Nov 2025");
            assert_eq!(format_time(TS, TimeFormat::Iso), "2025-11-16 00:05:18");
            assert_eq!(clock(TS), "00:05");
        });
        // Five hours west, and a zone on a half hour.
        with_offset(Some(-5 * 3600), || {
            assert_eq!(history_time(TS), "17:05:18 15 Nov 2025");
            let early = TS - 20 * 3600;
            assert_eq!(history_time(early), "21:05:18 14 Nov 2025");
            assert_eq!(
                format_time(early, TimeFormat::TwelveHour),
                "09:05:18 PM 14 Nov 2025"
            );
        });
        with_offset(Some(5 * 3600 + 1800), || {
            assert_eq!(time_of_day(TS), "03:35:18");
        });
    }

    #[test]
    fn a_time_without_a_zone_is_utc_and_says_so() {
        use crate::ui_prefs::TimeFormat;
        with_offset(None, || {
            assert_eq!(time_of_day(TS), "22:05:18 UTC");
            assert_eq!(clock(TS), "22:05 UTC");
            assert_eq!(history_time(TS), "22:05:18 15 Nov 2025 UTC");
            assert_eq!(format_time(TS, TimeFormat::Iso), "2025-11-15 22:05:18 UTC");
            assert_eq!(
                format_time(TS, TimeFormat::TwelveHour),
                "10:05:18 PM 15 Nov 2025 UTC"
            );
        });
        assert_eq!(time_of_day(TS), "22:05:18", "the next test has its own");
    }

    /// Set in the process that reads the machine's zone.
    #[cfg(unix)]
    const ZONE_CHILD: &str = "WEBPROBE_TIME_ZONE_CHILD";

    /// The offset the machine gives, read in a process of its own that has
    /// `TZ` set: one zone with summer time, one east and one west of UTC.
    /// Unix only: Windows does not take its zone from `TZ`.
    #[cfg(unix)]
    #[test]
    fn the_machines_offset_is_the_one_in_force_at_that_moment() {
        if let Some(expected) = std::env::var_os(ZONE_CHILD) {
            let found = (system_offset(WINTER), system_offset(SUMMER));
            let found = format!("{found:?}");
            assert_eq!(found, expected.to_string_lossy());
            return;
        }
        let name = concat!(
            module_path!(),
            "::the_machines_offset_is_the_one_in_force_at_that_moment"
        );
        // Test names leave the crate's name out.
        let name = name.split_once("::").map_or(name, |(_, rest)| rest);
        let exe = std::env::current_exe().expect("the test binary");
        for (zone, offsets) in [
            // Central Europe: an hour east in winter, two in summer.
            ("CET-1CEST,M3.5.0,M10.5.0/3", "(Some(3600), Some(7200))"),
            // New Zealand: summer time in January.
            ("NZST-12NZDT,M9.5.0,M4.1.0/3", "(Some(46800), Some(43200))"),
            // New York.
            ("EST5EDT,M3.2.0,M11.1.0", "(Some(-18000), Some(-14400))"),
            // No summer time.
            ("JST-9", "(Some(32400), Some(32400))"),
        ] {
            let out = webprobe_core::program::command(&exe)
                .args([name, "--exact", "--nocapture", "--test-threads=1"])
                .env("TZ", zone)
                .env(ZONE_CHILD, offsets)
                .output()
                .expect("the process starts");
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                out.status.success() && stdout.contains("1 passed"),
                "{zone}: {stdout}\n{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    /// Across midnight with the offsets of those zones: the date is the
    /// local one.
    #[test]
    fn the_date_is_the_local_one_on_both_sides_of_midnight() {
        // 2026-01-15 23:30:00 UTC.
        let late = WINTER + 11 * 3600 + 1800;
        with_offset(Some(3600), || {
            assert_eq!(history_time(late), "00:30:00 16 Jan 2026");
        });
        with_offset(Some(-18_000), || {
            assert_eq!(history_time(late), "18:30:00 15 Jan 2026");
            // 03:00 UTC is still the evening before in New York.
            assert_eq!(history_time(WINTER - 9 * 3600), "22:00:00 14 Jan 2026");
        });
        with_offset(Some(46_800), || {
            assert_eq!(history_time(WINTER), "01:00:00 16 Jan 2026");
            assert_eq!(utc_iso(WINTER), "2026-01-15 12:00:00 UTC");
        });
    }
}
