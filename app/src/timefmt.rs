//! Time columns as Burp writes them. Below `ui`, so tool modules can format
//! a time without depending on the UI module.

/// UTC time-of-day for a unix timestamp, for Burp's "Time requested" column
/// (build 52685 burp.Zxwu line 52).
pub(crate) fn time_of_day(ts: u64) -> String {
    let s = ts % 86_400;
    format!("{:02}:{:02}:{:02}", s / 3600, (s % 3600) / 60, s % 60)
}

/// A time for a table on screen, in the user's format (Settings >
/// Appearance); Burp's by default. Exports keep [`history_time`].
pub(crate) fn display_time(ts: u64) -> String {
    format_time(ts, crate::ui_prefs::with(|p| p.tables.time_format))
}

/// A time in one of the table formats.
pub(crate) fn format_time(ts: u64, format: crate::ui_prefs::TimeFormat) -> String {
    use crate::ui_prefs::TimeFormat;
    let Ok(t) = time::OffsetDateTime::from_unix_timestamp(ts as i64) else {
        return time_of_day(ts);
    };
    match format {
        TimeFormat::Burp => history_time(ts),
        TimeFormat::TimeOnly => time_of_day(ts),
        TimeFormat::Iso => format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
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
                "{:02}:{:02}:{:02} {ampm} {} {} {}",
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

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Burp's Time column ("22:05:18 15 Nov 2026").
pub(crate) fn history_time(ts: u64) -> String {
    match time::OffsetDateTime::from_unix_timestamp(ts as i64) {
        Ok(t) => {
            const M: [&str; 12] = [
                "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
            ];
            format!(
                "{:02}:{:02}:{:02} {} {} {}",
                t.hour(),
                t.minute(),
                t.second(),
                t.day(),
                M[(u8::from(t.month()) - 1) as usize],
                t.year()
            )
        }
        Err(_) => time_of_day(ts),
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
}
