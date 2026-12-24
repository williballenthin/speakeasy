//! `datetime`: dates and times.
use super::repr_str;
use crate::{bail, errors::Result};

const DAY: i64 = 86_400_000_000;
const MIN_YEAR: i64 = 1;
const MAX_YEAR: i64 = 9999;

/// A date and time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DateTime {
    /// Microseconds from 0001-01-01T00:00:00 to the local date and time.
    local: i64,
    /// Microseconds that the local time is ahead of UTC, or `None` if the text gives no time zone.
    pub utc_offset: Option<i64>,
}

impl DateTime {
    /// Get the microseconds from 1970-01-01T00:00:00Z. A time without a time zone counts as UTC.
    pub fn get_unix_micros(&self) -> i64 {
        self.local - self.utc_offset.unwrap_or(0) - (get_ordinal(1970, 1, 1) - 1) * DAY
    }

    /// Create a time in UTC from the microseconds since 1970-01-01T00:00:00Z.
    ///
    /// # Errors
    /// `EmuError::Value` if the year is not 1 to 9999.
    pub fn from_unix_micros(micros: i64) -> Result<Self> {
        let epoch = (get_ordinal(1970, 1, 1) - 1) * DAY;
        let end = (get_ordinal(MAX_YEAR + 1, 1, 1) - 1) * DAY;
        match micros.checked_add(epoch) {
            Some(local) if (0..end).contains(&local) => Ok(Self { local, utc_offset: Some(0) }),
            _ => bail!(Value, "date value out of range"),
        }
    }

    fn get_date(&self) -> [i64; 3] {
        get_date(self.local / DAY + 1)
    }

    pub fn year(&self) -> u32 {
        self.get_date()[0] as u32
    }

    pub fn month(&self) -> u32 {
        self.get_date()[1] as u32
    }

    pub fn day(&self) -> u32 {
        self.get_date()[2] as u32
    }

    /// Get the day of the week. Monday is 0.
    pub fn weekday(&self) -> u32 {
        (self.local / DAY % 7) as u32
    }

    pub fn hour(&self) -> u32 {
        (self.local % DAY / 3_600_000_000) as u32
    }

    pub fn minute(&self) -> u32 {
        (self.local / 60_000_000 % 60) as u32
    }

    pub fn second(&self) -> u32 {
        (self.local / 1_000_000 % 60) as u32
    }

    pub fn microsecond(&self) -> u32 {
        (self.local % 1_000_000) as u32
    }

    /// Parse a time: `datetime.fromisoformat`.
    ///
    /// # Errors
    /// `EmuError::Value` if the text has none of the ISO 8601 formats, or a field is out of range.
    pub fn fromisoformat(text: &str) -> Result<Self> {
        let Some(([year, month, day], time)) = parse_text(text) else {
            bail!(Value, "Invalid isoformat string: {}", repr_str(text));
        };
        if let Some(offset) = time.utc_offset.filter(|offset| offset.abs() >= DAY) {
            bail!(
                Value,
                "offset must be a timedelta strictly between -timedelta(hours=24) and timedelta(hours=24), not {}.",
                repr_timedelta(offset)
            );
        }
        Self::from_fields([year, month, day], time)
    }

    /// Create a time in UTC: `datetime.datetime`.
    ///
    /// # Errors
    /// `EmuError::Value` if a field is out of range.
    pub fn new(date: [u32; 3], time: [u32; 3], microsecond: u32) -> Result<Self> {
        if microsecond > 999_999 {
            bail!(Value, "microsecond must be in 0..999999");
        }
        let [hour, minute, second] = time.map(i64::from);
        let time = Time { hour, minute, second, micro: microsecond.into(), utc_offset: Some(0) };
        Self::from_fields(date.map(i64::from), time)
    }

    fn from_fields([year, month, day]: [i64; 3], time: Time) -> Result<Self> {
        if !(MIN_YEAR..=MAX_YEAR).contains(&year) {
            bail!(Value, "year {year} is out of range");
        }
        if !(1..=12).contains(&month) {
            bail!(Value, "month must be in 1..12");
        }
        if !(1..=get_days_in_month(year, month)).contains(&day) {
            bail!(Value, "day is out of range for month");
        }
        if time.hour > 23 {
            bail!(Value, "hour must be in 0..23");
        }
        if time.minute > 59 {
            bail!(Value, "minute must be in 0..59");
        }
        if time.second > 59 {
            bail!(Value, "second must be in 0..59");
        }
        let local = (get_ordinal(year, month, day) - 1) * DAY + time.get_micros();
        Ok(Self { local, utc_offset: time.utc_offset })
    }
}

#[derive(Clone, Copy, Default)]
struct Time {
    hour: i64,
    minute: i64,
    second: i64,
    micro: i64,
    utc_offset: Option<i64>,
}

impl Time {
    fn get_micros(&self) -> i64 {
        ((self.hour * 60 + self.minute) * 60 + self.second) * 1_000_000 + self.micro
    }
}

fn repr_timedelta(micros: i64) -> String {
    let (days, rest) = (micros.div_euclid(DAY), micros.rem_euclid(DAY));
    let parts = [("days", days), ("seconds", rest / 1_000_000), ("microseconds", rest % 1_000_000)];
    let parts: Vec<String> = parts
        .iter()
        .filter(|(_, value)| *value != 0)
        .map(|(name, value)| format!("{name}={value}"))
        .collect();
    format!("datetime.timedelta({})", parts.join(", "))
}

fn is_leap(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

fn get_days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 => 28 + i64::from(is_leap(year)),
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Get the number of a day. 0001-01-01 is day 1.
fn get_ordinal(year: i64, month: i64, day: i64) -> i64 {
    let years = year - 1;
    let days: i64 = (1..month).map(|month| get_days_in_month(year, month)).sum();
    years * 365 + years / 4 - years / 100 + years / 400 + days + day
}

fn get_date(ordinal: i64) -> [i64; 3] {
    let mut year = (ordinal - 1) / 366 + 1;
    while get_ordinal(year + 1, 1, 1) <= ordinal {
        year += 1;
    }
    let mut month = 1;
    while month < 12 && get_ordinal(year, month + 1, 1) <= ordinal {
        month += 1;
    }
    [year, month, ordinal - get_ordinal(year, month, 1) + 1]
}

fn parse_digits(text: Option<&[u8]>) -> Option<i64> {
    let text = text?;
    (!text.is_empty() && text.iter().all(u8::is_ascii_digit))
        .then(|| text.iter().fold(0, |value, digit| value * 10 + i64::from(digit - b'0')))
}

/// Get the length of the date. The character after the date can be any character.
fn find_date_end(text: &[char]) -> usize {
    let is_digit = |i: usize| text.get(i).is_some_and(char::is_ascii_digit);
    if text.len() == 7 {
        return 7;
    }
    if text[4] == '-' {
        if text[5] != 'W' {
            return 10;
        }
        if text.get(8) != Some(&'-') {
            return 8;
        }
        // The digits after YYYY-Www- are a time if there are two of them.
        return if text.len() > 10 && is_digit(10) { 8 } else { 10 };
    }
    if text[4] != 'W' {
        return 8;
    }
    let end = (7..text.len()).find(|&i| !is_digit(i)).unwrap_or(text.len());
    match end {
        0..9 => end,
        _ if end % 2 == 0 => 7,
        _ => 8,
    }
}

fn parse_text(text: &str) -> Option<([i64; 3], Time)> {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() < 7 {
        return None;
    }
    let end = find_date_end(&chars).min(chars.len());
    let date: String = chars[..end].iter().collect();
    let time: Option<String> = chars.get(end + 1..).map(|time| time.iter().collect());
    let date = parse_date(date.as_bytes())?;
    let time = time.map_or(Some(Time::default()), |time| parse_time(time.as_bytes()))?;
    Some((date, time))
}

fn parse_date(text: &[u8]) -> Option<[i64; 3]> {
    if ![7, 8, 10].contains(&text.len()) {
        return None;
    }
    let year = parse_digits(text.get(..4))?;
    let has_separator = text[4] == b'-';
    let separator = usize::from(has_separator);
    let mut at = 4 + separator;
    if text.get(at) == Some(&b'W') {
        let week = parse_digits(text.get(at + 1..at + 3))?;
        at += 3;
        let mut day = 1;
        if at < text.len() {
            if (text[at] == b'-') != has_separator {
                return None;
            }
            at += separator;
            day = parse_digits(text.get(at..))?;
            if text.len() != at + 1 {
                return None;
            }
        }
        return get_date_of_week(year, week, day);
    }
    let month = parse_digits(text.get(at..at + 2))?;
    at += 2;
    if (text.get(at) == Some(&b'-')) != has_separator {
        return None;
    }
    at += separator;
    let day = parse_digits(text.get(at..at + 2))?;
    (text.len() == at + 2).then_some([year, month, day])
}

fn get_date_of_week(year: i64, week: i64, day: i64) -> Option<[i64; 3]> {
    if !(MIN_YEAR..=MAX_YEAR).contains(&year) || !(1..=7).contains(&day) {
        return None;
    }
    let first_day = get_ordinal(year, 1, 1);
    // 0 is Monday.
    let first_weekday = (first_day + 6) % 7;
    let has_week_53 = first_weekday == 3 || first_weekday == 2 && is_leap(year);
    if !(1..=52 + i64::from(has_week_53)).contains(&week) {
        return None;
    }
    let mut first_monday = first_day - first_weekday;
    if first_weekday > 3 {
        first_monday += 7;
    }
    let ordinal = first_monday + (week - 1) * 7 + day - 1;
    (ordinal >= 1).then(|| get_date(ordinal))
}

fn parse_time(text: &[u8]) -> Option<Time> {
    let zone = text.iter().position(|c| b"+-Z".contains(c)).unwrap_or(text.len());
    let (mut time, is_complete) = parse_clock(text, 0, zone)?;
    if zone == text.len() {
        return is_complete.then_some(time);
    }
    if text[zone] == b'Z' {
        time.utc_offset = Some(0);
        return (zone + 1 == text.len()).then_some(time);
    }
    let (offset, is_complete) = parse_clock(text, zone + 1, text.len())?;
    let sign = if text[zone] == b'-' { -1 } else { 1 };
    time.utc_offset = Some(sign * offset.get_micros());
    is_complete.then_some(time)
}

/// Parse `HH[:?MM[:?SS[{.,:}f+]]]` in a range of the text. Also return whether the text ends after it.
fn parse_clock(text: &[u8], mut at: usize, end: usize) -> Option<(Time, bool)> {
    let mut fields = [0; 3];
    let mut has_separator = false;
    let mut ends_at_field = false;
    for (i, field) in fields.iter_mut().enumerate() {
        *field = parse_digits(text.get(at..at + 2))?;
        let next = text.get(at + 2).copied();
        at += 3;
        if i == 0 {
            has_separator = next == Some(b':');
        }
        if at >= end {
            ends_at_field = true;
            break;
        }
        match next {
            Some(b':') if has_separator => {}
            Some(b'.' | b',') => break,
            _ if has_separator => return None,
            _ => at -= 1,
        }
    }
    let [hour, minute, second] = fields;
    let mut time = Time { hour, minute, second, ..Time::default() };
    if ends_at_field {
        return Some((time, at > text.len()));
    }
    let count = (end - at).min(6);
    let digits = text.get(at..at + count).filter(|digits| digits.iter().all(u8::is_ascii_digit))?;
    time.micro =
        (0..6).fold(0, |value, i| value * 10 + digits.get(i).map_or(0, |digit| i64::from(digit - b'0')));
    let rest = text[at + count..].iter().find(|c| !c.is_ascii_digit());
    Some((time, rest.is_none()))
}
