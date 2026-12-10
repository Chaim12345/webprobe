//! Time columns as Burp writes them. Below `ui`, so tool modules can format
//! a time without depending on the UI module.

/// UTC time-of-day for a unix timestamp, for Burp's "Time requested" column
/// (build 52685 burp.Zxwu line 52).
pub(crate) fn time_of_day(ts: u64) -> String {
    let s = ts % 86_400;
    format!("{:02}:{:02}:{:02}", s / 3600, (s % 3600) / 60, s % 60)
}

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
