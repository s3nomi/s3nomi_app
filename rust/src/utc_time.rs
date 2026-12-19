//! Zero-dependency UTC date/time arithmetic, formatting, and strict RFC 3339 parsing.
//!
//! Uses Howard Hinnant's `civil_from_days` / `days_from_civil` algorithms over
//! `std::time::SystemTime` on native targets and `js_sys::Date::now()` on `wasm32`.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UtcDateTime {
    pub year: i32,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    pub millis: u16,
    epoch_millis: i64,
}

impl UtcDateTime {
    pub const UNIX_EPOCH: Self = Self {
        year: 1970,
        month: 1,
        day: 1,
        hour: 0,
        minute: 0,
        second: 0,
        millis: 0,
        epoch_millis: 0,
    };

    pub fn now() -> Self {
        Self::from_unix_millis(now_unix_millis())
    }

    pub fn from_unix_millis(epoch_millis: i64) -> Self {
        let total_secs = epoch_millis.div_euclid(1_000);
        let millis = epoch_millis.rem_euclid(1_000) as u16;
        let days = total_secs.div_euclid(86_400);
        let sec_of_day = total_secs.rem_euclid(86_400) as u32;
        let hour = (sec_of_day / 3_600) as u8;
        let minute = ((sec_of_day % 3_600) / 60) as u8;
        let second = (sec_of_day % 60) as u8;
        let (year, month, day) = civil_from_days(days);
        Self {
            year,
            month,
            day,
            hour,
            minute,
            second,
            millis,
            epoch_millis,
        }
    }

    pub fn from_ymd_hms(
        year: i32,
        month: u8,
        day: u8,
        hour: u8,
        minute: u8,
        second: u8,
    ) -> Option<Self> {
        let max_day = days_in_month(year, month)?;
        if day < 1 || day > max_day || hour > 23 || minute > 59 || second > 59 {
            return None;
        }
        let days = days_from_civil(year, month, day);
        let secs = days
            .checked_mul(86_400)?
            .checked_add(i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second))?;
        let epoch_millis = secs.checked_mul(1_000)?;
        Some(Self {
            year,
            month,
            day,
            hour,
            minute,
            second,
            millis: 0,
            epoch_millis,
        })
    }

    pub fn parse_rfc3339(raw: &str) -> Option<Self> {
        parse_rfc3339_to_epoch_millis(raw).map(Self::from_unix_millis)
    }

    pub const fn timestamp_millis(&self) -> i64 {
        self.epoch_millis
    }

    /// Formats as AWS SigV4 `x-amz-date`: `YYYYMMDDTHHMMSSZ`.
    pub fn format_sigv4_iso(&self) -> String {
        format!(
            "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )
    }

    /// Formats as AWS SigV4 credential scope date stamp: `YYYYMMDD`.
    pub fn format_sigv4_date(&self) -> String {
        format!("{:04}{:02}{:02}", self.year, self.month, self.day)
    }

    /// Formats as RFC 3339 UTC timestamp with second precision: `YYYY-MM-DDTHH:MM:SSZ`.
    pub fn format_rfc3339_secs(&self) -> String {
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )
    }

    /// Formats as RFC 3339 UTC timestamp with millisecond precision: `YYYY-MM-DDTHH:MM:SS.sssZ`.
    pub fn format_rfc3339_millis(&self) -> String {
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
            self.year, self.month, self.day, self.hour, self.minute, self.second, self.millis
        )
    }
}

/// Returns the current UTC wall-clock time in Unix epoch milliseconds.
pub fn now_unix_millis() -> i64 {
    #[cfg(target_arch = "wasm32")]
    {
        let ms = js_sys::Date::now();
        if ms.is_finite() {
            ms.floor() as i64
        } else {
            0
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            Ok(dur) => i64::try_from(dur.as_millis()).unwrap_or(i64::MAX),
            Err(err) => {
                let dur = err.duration();
                let ms = i64::try_from(dur.as_millis()).unwrap_or(i64::MAX);
                ms.saturating_neg()
            }
        }
    }
}

/// Howard Hinnant's `civil_from_days`: converts days since `1970-01-01` to `(year, month, day)`.
pub const fn civil_from_days(days: i64) -> (i32, u8, u8) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u32;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = (y + if m <= 2 { 1 } else { 0 }) as i32;
    (year, m as u8, d as u8)
}

/// Howard Hinnant's `days_from_civil`: converts `(year, month, day)` to days since `1970-01-01`.
pub const fn days_from_civil(year: i32, month: u8, day: u8) -> i64 {
    let y = (year as i64) - if month <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400) as u32;
    let m_adj = (month as u32) + if month > 2 { 0 } else { 12 };
    let doy = (153 * (m_adj - 3) + 2) / 5 + (day as u32) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

const fn is_leap_year(year: i32) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

const fn days_in_month(year: i32, month: u8) -> Option<u8> {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 => Some(if is_leap_year(year) { 29 } else { 28 }),
        _ => None,
    }
}

const fn parse_two_digits(a: u8, b: u8) -> Option<u8> {
    if a.is_ascii_digit() && b.is_ascii_digit() {
        Some((a - b'0') * 10 + (b - b'0'))
    } else {
        None
    }
}

const fn parse_four_digits(bytes: &[u8]) -> Option<i32> {
    if bytes.len() < 4
        || !bytes[0].is_ascii_digit()
        || !bytes[1].is_ascii_digit()
        || !bytes[2].is_ascii_digit()
        || !bytes[3].is_ascii_digit()
    {
        return None;
    }
    Some(
        ((bytes[0] - b'0') as i32) * 1_000
            + ((bytes[1] - b'0') as i32) * 100
            + ((bytes[2] - b'0') as i32) * 10
            + ((bytes[3] - b'0') as i32),
    )
}

/// Strictly parses an RFC 3339 date-time string into UTC Unix epoch milliseconds.
///
/// Supports `T`/`t` separator, optional fractional seconds (`.s+`), and `Z`/`z` or `±HH:MM` offsets.
/// Rejects invalid calendar dates (including non-leap Feb 29), malformed fractions, invalid offsets,
/// and trailing characters.
pub fn parse_rfc3339_to_epoch_millis(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    // Minimum RFC 3339 length: "YYYY-MM-DDTHH:MM:SSZ" (20 bytes)
    if bytes.len() < 20 {
        return None;
    }
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || !(bytes[10] == b'T' || bytes[10] == b't')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }

    let year = parse_four_digits(&bytes[0..4])?;
    let month = parse_two_digits(bytes[5], bytes[6])?;
    let day = parse_two_digits(bytes[8], bytes[9])?;
    let hour = parse_two_digits(bytes[11], bytes[12])?;
    let minute = parse_two_digits(bytes[14], bytes[15])?;
    let second = parse_two_digits(bytes[17], bytes[18])?;

    let max_day = days_in_month(year, month)?;
    if day < 1 || day > max_day || hour > 23 || minute > 59 || second > 59 {
        return None;
    }

    let mut idx = 19usize;
    let mut millis: i64 = 0;
    if idx < bytes.len() && bytes[idx] == b'.' {
        idx += 1;
        let frac_start = idx;
        while idx < bytes.len() && bytes[idx].is_ascii_digit() {
            let pos = idx - frac_start;
            let digit = i64::from(bytes[idx] - b'0');
            match pos {
                0 => millis += digit * 100,
                1 => millis += digit * 10,
                2 => millis += digit,
                _ => {}
            }
            idx += 1;
        }
        if idx == frac_start {
            return None;
        }
    }

    let offset_secs: i64 = match &bytes[idx..] {
        [b'Z'] | [b'z'] => 0,
        [sign @ (b'+' | b'-'), h1, h2, b':', m1, m2] => {
            let oh = parse_two_digits(*h1, *h2)?;
            let om = parse_two_digits(*m1, *m2)?;
            if oh > 23 || om > 59 {
                return None;
            }
            let total = i64::from(oh) * 3_600 + i64::from(om) * 60;
            if *sign == b'-' {
                -total
            } else {
                total
            }
        }
        _ => return None,
    };

    let days = days_from_civil(year, month, day);
    let local_secs = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second))?;
    let utc_secs = local_secs.checked_sub(offset_secs)?;
    utc_secs.checked_mul(1_000)?.checked_add(millis)
}

/// Parses an HTTP `Date` header (RFC 7231 IMF-fixdate, e.g. `"Sun, 06 Nov 1994 08:49:37 GMT"`)
/// into UTC Unix epoch milliseconds (`43.1`).
pub fn parse_http_date_to_epoch_millis(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    // IMF-fixdate: "Sun, 06 Nov 1994 08:49:37 GMT"
    let after_comma = match trimmed.split_once(',') {
        Some((_, rest)) => rest.trim(),
        None => trimmed,
    };
    let mut parts = after_comma.split_ascii_whitespace();
    let day_str = parts.next()?;
    let mon_str = parts.next()?;
    let year_str = parts.next()?;
    let time_str = parts.next()?;
    let tz_str = parts.next()?;
    if parts.next().is_some() || !tz_str.eq_ignore_ascii_case("GMT") {
        return None;
    }
    let day: u8 = day_str.parse().ok()?;
    let month: u8 = match mon_str.to_ascii_lowercase().as_str() {
        "jan" => 1,
        "feb" => 2,
        "mar" => 3,
        "apr" => 4,
        "may" => 5,
        "jun" => 6,
        "jul" => 7,
        "aug" => 8,
        "sep" => 9,
        "oct" => 10,
        "nov" => 11,
        "dec" => 12,
        _ => return None,
    };
    let year: i32 = year_str.parse().ok()?;
    let t = time_str.as_bytes();
    if t.len() != 8 || t[2] != b':' || t[5] != b':' {
        return None;
    }
    let hour = parse_two_digits(t[0], t[1])?;
    let minute = parse_two_digits(t[3], t[4])?;
    let second = parse_two_digits(t[6], t[7])?;
    UtcDateTime::from_ymd_hms(year, month, day, hour, minute, second)
        .map(|dt| dt.timestamp_millis())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_civil_epoch_and_leap_year_roundtrips() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(days_from_civil(1969, 12, 31), -1);
        assert_eq!(civil_from_days(-1), (1969, 12, 31));

        // Exhaustive day-by-day monotonicity & round-trip across 1970..=2100 (400-year leap rules)
        let start = days_from_civil(1968, 1, 1);
        let end = days_from_civil(2101, 12, 31);
        for d in start..=end {
            let (y, m, day) = civil_from_days(d);
            assert_eq!(days_from_civil(y, m, day), d);
            assert!((1..=12).contains(&m));
            let max_d = days_in_month(y, m).unwrap();
            assert!(day >= 1 && day <= max_d);
        }

        // Century leap-year rules: 2000 & 2024 are leap years; 1900 & 2100 are NOT
        assert!(parse_rfc3339_to_epoch_millis("2000-02-29T00:00:00Z").is_some());
        assert!(parse_rfc3339_to_epoch_millis("2024-02-29T23:59:59Z").is_some());
        assert!(parse_rfc3339_to_epoch_millis("1900-02-29T00:00:00Z").is_none());
        assert!(parse_rfc3339_to_epoch_millis("2023-02-29T00:00:00Z").is_none());
        assert!(parse_rfc3339_to_epoch_millis("2100-02-29T00:00:00Z").is_none());
    }

    #[test]
    fn test_pre_epoch_and_post_epoch_formatting_and_parsing() {
        let pre = UtcDateTime::from_unix_millis(-1);
        assert_eq!(pre.year, 1969);
        assert_eq!(pre.month, 12);
        assert_eq!(pre.day, 31);
        assert_eq!(pre.hour, 23);
        assert_eq!(pre.minute, 59);
        assert_eq!(pre.second, 59);
        assert_eq!(pre.millis, 999);
        assert_eq!(pre.format_rfc3339_millis(), "1969-12-31T23:59:59.999Z");
        assert_eq!(
            parse_rfc3339_to_epoch_millis("1969-12-31T23:59:59.999Z"),
            Some(-1)
        );

        let dt = UtcDateTime::from_ymd_hms(2026, 10, 11, 4, 5, 6).unwrap();
        assert_eq!(dt.format_sigv4_iso(), "20261011T040506Z");
        assert_eq!(dt.format_sigv4_date(), "20261011");
        assert_eq!(dt.format_rfc3339_secs(), "2026-10-11T04:05:06Z");
        assert_eq!(dt.format_rfc3339_millis(), "2026-10-11T04:05:06.000Z");
    }

    #[test]
    fn test_rfc3339_fractions_offsets_and_invalid_inputs() {
        assert_eq!(
            parse_rfc3339_to_epoch_millis("2024-01-02T03:04:05.000Z"),
            Some(1_704_164_645_000)
        );
        assert_eq!(
            parse_rfc3339_to_epoch_millis("2024-01-02t03:04:05.2z"),
            Some(1_704_164_645_200)
        );
        assert_eq!(
            parse_rfc3339_to_epoch_millis("2024-01-02T03:04:05.25Z"),
            Some(1_704_164_645_250)
        );
        assert_eq!(
            parse_rfc3339_to_epoch_millis("2024-01-02T03:04:05.250999Z"),
            Some(1_704_164_645_250)
        );
        assert_eq!(
            parse_rfc3339_to_epoch_millis("2024-01-02T03:04:05+02:00"),
            Some(1_704_164_645_000 - 2 * 3_600_000)
        );
        assert_eq!(
            parse_rfc3339_to_epoch_millis("2024-01-02T03:04:05-05:30"),
            Some(1_704_164_645_000 + (5 * 3_600 + 30 * 60) * 1_000)
        );
        assert_eq!(
            parse_rfc3339_to_epoch_millis("2024-01-02T03:04:05-00:00"),
            Some(1_704_164_645_000)
        );

        for invalid in [
            "",
            "not-a-date",
            "2024-01-02 03:04:05Z",
            "2024-00-02T03:04:05Z",
            "2024-13-02T03:04:05Z",
            "2024-04-31T00:00:00Z",
            "2024-01-00T00:00:00Z",
            "2024-01-02T24:00:00Z",
            "2024-01-02T00:60:00Z",
            "2024-01-02T00:00:60Z",
            "2024-01-02T00:00:00.Z",
            "2024-01-02T00:00:00",
            "2024-01-02T00:00:00+24:00",
            "2024-01-02T00:00:00+00:60",
            "2024-01-02T00:00:00+0200",
            "2024-01-02T00:00:00Zextra",
        ] {
            assert_eq!(
                parse_rfc3339_to_epoch_millis(invalid),
                None,
                "Expected invalid RFC 3339 string '{invalid}' to be rejected"
            );
        }
    }
}
