//! Calendar days without a date dependency. Everything egrix needs is "which
//! day did this happen" and "how many days ago was that", so a day number
//! (days since 1970-01-01, UTC) is the only time type in the crate.

use std::time::{SystemTime, UNIX_EPOCH};

pub type Day = i64;

pub fn today() -> Day {
    day_of(SystemTime::now())
}

pub fn day_of(t: SystemTime) -> Day {
    t.duration_since(UNIX_EPOCH).map(|d| (d.as_secs() / 86_400) as Day).unwrap_or(0)
}

/// Days from civil date (Howard Hinnant's algorithm).
pub fn from_ymd(y: i64, m: i64, d: i64) -> Day {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

pub fn to_ymd(day: Day) -> (i64, i64, i64) {
    let z = day + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// Parse the leading `YYYY-MM-DD` of an ISO timestamp.
pub fn parse_iso(s: &str) -> Option<Day> {
    let b = s.as_bytes();
    if b.len() < 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let num = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let (y, m, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    ((1..=12).contains(&m) && (1..=31).contains(&d)).then(|| from_ymd(y, m, d))
}

pub fn format(day: Day) -> String {
    let (y, m, d) = to_ymd(day);
    format!("{y:04}-{m:02}-{d:02}")
}

pub fn ago(day: Day, today: Day) -> String {
    match today - day {
        n if n <= 0 => "today".into(),
        1 => "1 day ago".into(),
        n => format!("{n} days ago"),
    }
}

/// `7d`, `2w`, `3m` or a bare number of days. `0d` is today.
pub fn parse_span(s: &str) -> Option<i64> {
    let s = s.trim();
    let (num, mult) = match s.chars().last()? {
        'd' => (&s[..s.len() - 1], 1),
        'w' => (&s[..s.len() - 1], 7),
        'm' => (&s[..s.len() - 1], 30),
        _ => (s, 1),
    };
    num.parse::<i64>().ok().filter(|n| *n >= 0)?.checked_mul(mult)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_round_trip() {
        assert_eq!(from_ymd(1970, 1, 1), 0);
        for day in [0, 59, 60, 11_016, 20_788, 30_000] {
            let (y, m, d) = to_ymd(day);
            assert_eq!(from_ymd(y, m, d), day);
        }
        assert_eq!(format(from_ymd(2026, 11, 30)), "2026-11-30");
    }

    #[test]
    fn parses_timestamps_and_spans() {
        assert_eq!(parse_iso("2026-11-28T10:00:00Z"), Some(from_ymd(2026, 11, 28)));
        assert_eq!(parse_iso("not a date"), None);
        assert_eq!(parse_span("7d"), Some(7));
        assert_eq!(parse_span("2w"), Some(14));
        assert_eq!(parse_span("0d"), Some(0));
        assert_eq!(parse_span("-1d"), None);
        assert_eq!(parse_span("9223372036854775807w"), None);
        assert_eq!(ago(10, 12), "2 days ago");
    }
}
