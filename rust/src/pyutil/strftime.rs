//! `strftime` of a time without a time zone, with the directives and flags of the GNU C library in the C locale.
use super::datetime::DateTime;

const DAYS: [&str; 7] = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];
const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

/// The flags and the width of a directive.
#[derive(Clone, Copy, Default)]
struct Spec {
    pad: Option<char>,
    is_upper: bool,
    is_lower: bool,
    width: usize,
}

impl Spec {
    /// Add a text, with padding on the left up to the width.
    fn add_text(&self, out: &mut String, text: &str) {
        self.add_padding(out, text.chars().count());
        match self {
            Self { is_lower: true, .. } => *out += &text.to_lowercase(),
            Self { is_upper: true, .. } => *out += &text.to_uppercase(),
            _ => *out += text,
        }
    }

    fn add_padding(&self, out: &mut String, length: usize) {
        let fill = if self.pad == Some('0') { '0' } else { ' ' };
        out.extend(std::iter::repeat_n(fill, self.width.saturating_sub(length)));
    }

    fn add_number(&self, out: &mut String, digits: usize, value: i64) {
        let sign = if value < 0 { "-" } else { "" };
        let number = value.unsigned_abs().to_string();
        let padding = digits.max(self.width).saturating_sub(sign.len() + number.len());
        match self.pad {
            Some('-') => self.add_text(out, &format!("{sign}{number}")),
            Some('_') => {
                out.extend(std::iter::repeat_n(' ', padding));
                *out += &format!("{sign}{number}");
            }
            _ => {
                *out += sign;
                out.extend(std::iter::repeat_n('0', padding));
                *out += &number;
            }
        }
    }

    /// Add a number that has spaces in place of zeros if no flag selects another padding.
    fn add_space_number(mut self, out: &mut String, value: i64) {
        if self.pad.is_none() {
            self.pad = Some('_');
        }
        self.add_number(out, 2, value);
    }
}

/// Get the ISO 8601 year and week.
fn get_iso_week(time: &DateTime) -> (i64, i64) {
    let year = i64::from(time.year());
    let days_in_year =
        |year: i64| if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) { 366 } else { 365 };
    // The Thursday of a week is in the year of the week.
    let thursday = get_year_day(time) - i64::from(time.weekday()) + 3;
    if thursday < 0 {
        (year - 1, (thursday + days_in_year(year - 1)) / 7 + 1)
    } else if thursday >= days_in_year(year) {
        (year + 1, (thursday - days_in_year(year)) / 7 + 1)
    } else {
        (year, thursday / 7 + 1)
    }
}

/// Get the day of the year. January 1 is 0.
fn get_year_day(time: &DateTime) -> i64 {
    const DAYS_BEFORE: [i64; 12] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
    let year = time.year();
    let is_leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let leap_day = i64::from(is_leap && time.month() > 2);
    DAYS_BEFORE[time.month() as usize - 1] + i64::from(time.day()) - 1 + leap_day
}

/// Add the text of a directive. Return `false` if the directive is not valid.
fn add_directive(
    out: &mut String,
    time: &DateTime,
    mut spec: Spec,
    change_case: bool,
    modifier: Option<char>,
    directive: char,
) -> bool {
    let year = i64::from(time.year());
    let hour = i64::from(time.hour());
    let hour12 = (hour + 11) % 12 + 1;
    let (year_day, weekday) = (get_year_day(time), i64::from(time.weekday()));
    let is_valid = match directive {
        'a' | 'A' | 'D' | 'F' => modifier.is_none(),
        'b' | 'h' | 'B' | 'd' | 'e' | 'H' | 'I' | 'k' | 'l' | 'j' | 'M' | 'm' | 'S' | 'U' | 'V' | 'g'
        | 'G' | 'W' | 'w' => modifier != Some('E'),
        'c' | 'X' | 'x' | 'Y' => modifier != Some('O'),
        _ => true,
    };
    if !is_valid {
        return false;
    }
    let mut add_format = |format: &str| {
        let text = format_time(time, format, spec.is_upper, spec.width);
        spec.add_text(out, &text);
    };
    match directive {
        'c' => add_format("%a %b %e %H:%M:%S %Y"),
        'D' | 'x' => add_format("%m/%d/%y"),
        'F' => add_format("%Y-%m-%d"),
        'R' => add_format("%H:%M"),
        'r' => add_format("%I:%M:%S %p"),
        'T' | 'X' => add_format("%H:%M:%S"),
        '%' => spec.add_text(out, "%"),
        'n' => spec.add_text(out, "\n"),
        't' => spec.add_text(out, "\t"),
        // A time without a time zone has no name for it.
        'Z' if spec.pad == Some('-') => {}
        'z' => {}
        'Z' => spec.add_text(out, ""),
        'a' | 'A' | 'b' | 'h' | 'B' => {
            spec.is_upper |= change_case;
            let name = if matches!(directive, 'a' | 'A') {
                DAYS[weekday as usize]
            } else {
                MONTHS[time.month() as usize - 1]
            };
            spec.add_text(out, if matches!(directive, 'A' | 'B') { name } else { &name[..3] });
        }
        'p' | 'P' => {
            spec.is_lower = change_case || directive == 'P';
            spec.add_text(out, if hour < 12 { "AM" } else { "PM" });
        }
        'C' => spec.add_number(out, 1, year / 100),
        'd' => spec.add_number(out, 2, time.day().into()),
        'e' => spec.add_space_number(out, time.day().into()),
        'H' => spec.add_number(out, 2, hour),
        'I' => spec.add_number(out, 2, hour12),
        'k' => spec.add_space_number(out, hour),
        'l' => spec.add_space_number(out, hour12),
        'j' => spec.add_number(out, 3, year_day + 1),
        'M' => spec.add_number(out, 2, time.minute().into()),
        'm' => spec.add_number(out, 2, time.month().into()),
        'S' => spec.add_number(out, 2, time.second().into()),
        's' => spec.add_number(out, 1, time.get_unix_micros().div_euclid(1_000_000)),
        'u' => spec.add_number(out, 1, weekday + 1),
        'w' => spec.add_number(out, 1, (weekday + 1) % 7),
        'U' => spec.add_number(out, 2, (year_day - (weekday + 1) % 7 + 7) / 7),
        'W' => spec.add_number(out, 2, (year_day - weekday + 7) / 7),
        'V' => spec.add_number(out, 2, get_iso_week(time).1),
        'g' => spec.add_number(out, 2, get_iso_week(time).0.rem_euclid(100)),
        'G' => spec.add_number(out, 1, get_iso_week(time).0),
        'Y' => spec.add_number(out, 1, year),
        'y' => spec.add_number(out, 2, year % 100),
        _ => return false,
    }
    true
}

/// Format the time. `max_length` limits the width of a directive.
fn format_time(time: &DateTime, format: &str, is_upper: bool, max_length: usize) -> String {
    let mut out = String::new();
    let mut rest = format;
    while let Some(at) = rest.find('%') {
        out += &rest[..at];
        rest = &rest[at..];
        let mut chars = rest[1..].chars().peekable();
        let mut length = 1;
        let mut spec = Spec { is_upper, ..Default::default() };
        let mut change_case = false;
        while let Some(flag) = chars.next_if(|c| "_-0^#".contains(*c)) {
            match flag {
                '^' => spec.is_upper = true,
                '#' => change_case = true,
                _ => spec.pad = Some(flag),
            }
            length += 1;
        }
        while let Some(digit) = chars.next_if(char::is_ascii_digit) {
            let digit = digit as usize - '0' as usize;
            spec.width = spec.width.saturating_mul(10).saturating_add(digit).min(i32::MAX as usize);
            length += 1;
        }
        let modifier = chars.next_if(|c| "EO".contains(*c));
        length += usize::from(modifier.is_some());
        let directive = chars.next();
        spec.width = spec.width.min(max_length);
        let is_valid = directive
            .is_some_and(|directive| add_directive(&mut out, time, spec, change_case, modifier, directive));
        length += directive.map_or(0, char::len_utf8);
        if !is_valid {
            spec.is_lower = false;
            spec.is_upper |= change_case && matches!(directive, Some('b' | 'h' | 'B'));
            spec.add_text(&mut out, &rest[..length]);
        }
        rest = &rest[length..];
    }
    out + rest
}

/// Format the time as the C function does with a buffer that grows. A text that is too long for the largest buffer is
/// empty.
fn format_time_in_buffer(time: &DateTime, format: &str, buffer_size: &mut usize) -> String {
    let limit = format.len().saturating_mul(256);
    let mut largest = *buffer_size;
    while largest < limit {
        largest *= 2;
    }
    let text = format_time(time, format, false, largest);
    while (text.is_empty() || text.len() >= *buffer_size) && *buffer_size < largest {
        *buffer_size *= 2;
    }
    if text.len() < *buffer_size { text } else { String::new() }
}

impl DateTime {
    /// Format the time: `datetime.strftime` of a time without a time zone.
    ///
    /// The C function formats each run of ASCII characters. A NUL or a character that is not ASCII, and the text that
    /// follows it up to the next `%`, stay as they are.
    pub fn strftime(&self, format: &str) -> String {
        let mut wrapped = String::new();
        let mut rest = format;
        while let Some(at) = rest.find('%') {
            wrapped += &rest[..at];
            let directive = &rest[at + 1..];
            let length = match directive.chars().next() {
                Some('z' | 'Z') => 1,
                Some(':') if directive.starts_with(":z") => 2,
                Some('f') => {
                    wrapped += &format!("{:06}", self.microsecond());
                    1
                }
                next => {
                    wrapped.push('%');
                    wrapped.extend(next);
                    next.map_or(0, char::len_utf8)
                }
            };
            rest = &directive[length..];
        }
        wrapped += rest;
        let mut out = String::new();
        let mut buffer_size = 1024;
        let mut rest = wrapped.as_str();
        while !rest.is_empty() {
            let end = rest.find(|c: char| c == '\0' || !c.is_ascii()).unwrap_or(rest.len());
            if end > 0 {
                out += &format_time_in_buffer(self, &rest[..end], &mut buffer_size);
            }
            rest = &rest[end..];
            let end = rest.find('%').unwrap_or(rest.len());
            out += &rest[..end];
            rest = &rest[end..];
        }
        out
    }
}
