/// A conversion of a printf format: the flags, the width and the precision.
#[derive(Clone, Copy, Debug, Default)]
pub struct Conversion<'a> {
    pub flags: &'a str,
    pub width: usize,
    pub precision: Option<usize>,
}

impl Conversion<'_> {
    fn has(&self, flag: char) -> bool {
        self.flags.contains(flag)
    }

    fn get_sign(&self, is_negative: bool) -> &'static str {
        match () {
            _ if is_negative => "-",
            _ if self.has('+') => "+",
            _ if self.has(' ') => " ",
            _ => "",
        }
    }

    fn pad_number(&self, prefix: &str, digits: &str, can_zero_fill: bool) -> String {
        let is_zero_filled = can_zero_fill && self.has('0') && !self.has('-');
        let size = if is_zero_filled { self.width.saturating_sub(prefix.len()) } else { 0 };
        self.pad(&format!("{prefix}{digits:0>size$}"))
    }

    fn pad(&self, text: &str) -> String {
        let padding = " ".repeat(self.width.saturating_sub(text.chars().count()));
        if self.has('-') { format!("{text}{padding}") } else { format!("{padding}{text}") }
    }

    fn format_digits(&self, prefix: &str, digits: &str) -> String {
        // The value 0 with the precision 0 has no digits.
        let digits = if digits == "0" && self.precision == Some(0) { "" } else { digits };
        let size = self.precision.unwrap_or(0);
        self.pad_number(prefix, &format!("{digits:0>size$}"), self.precision.is_none())
    }

    /// `%d`.
    pub fn format_signed(&self, value: i64) -> String {
        self.format_digits(self.get_sign(value < 0), &value.unsigned_abs().to_string())
    }

    /// `%u`, `%o`, `%x` and `%X`.
    pub fn format_unsigned(&self, value: u64, conversion: char) -> String {
        if conversion == 'o' && self.has('#') {
            // The prefix is a digit, so it counts for the precision.
            let precision = self.precision.unwrap_or(0);
            let digits = if value == 0 { String::new() } else { format!("{value:o}") };
            let digits = format!("{digits:0>precision$}");
            let prefix = if digits.starts_with('0') { "" } else { "0" };
            return self.pad_number(prefix, &digits, self.precision.is_none());
        }
        let (digits, prefix) = match conversion {
            'o' => (format!("{value:o}"), ""),
            'X' => (format!("{value:X}"), "0X"),
            'x' => (format!("{value:x}"), "0x"),
            _ => (value.to_string(), ""),
        };
        self.format_digits(if self.has('#') && value != 0 { prefix } else { "" }, &digits)
    }

    /// `%s` and `%c`. `%c` ignores the precision.
    pub fn format_str(&self, text: &str) -> String {
        match self.precision {
            Some(precision) => self.pad(&text.chars().take(precision).collect::<String>()),
            None => self.pad(text),
        }
    }

    /// `%e`, `%f`, `%g` and their uppercase forms.
    pub fn format_float(&self, value: f64, conversion: char) -> String {
        let precision = self.precision.unwrap_or(6);
        let is_alternate = self.has('#');
        let magnitude = value.abs();
        let text = if value.is_nan() {
            "nan".to_owned()
        } else if value.is_infinite() {
            "inf".to_owned()
        } else {
            match conversion.to_ascii_lowercase() {
                'e' => format_exponent(magnitude, precision, is_alternate),
                'f' => format_fixed(magnitude, precision, is_alternate),
                _ => format_general(magnitude, precision.max(1), is_alternate),
            }
        };
        let text = if conversion.is_ascii_uppercase() { text.to_ascii_uppercase() } else { text };
        self.pad_number(self.get_sign(value.is_sign_negative() && !value.is_nan()), &text, true)
    }
}

fn format_fixed(value: f64, precision: usize, is_alternate: bool) -> String {
    let point = if precision == 0 && is_alternate { "." } else { "" };
    format!("{value:.precision$}{point}")
}

fn split_exponent(value: f64, precision: usize) -> (String, i32) {
    let text = format!("{value:.precision$e}");
    let (mantissa, exponent) = text.split_once('e').expect("the format has an exponent");
    (mantissa.to_owned(), exponent.parse().expect("the exponent is an integer"))
}

fn join_exponent(mantissa: &str, exponent: i32) -> String {
    let sign = if exponent < 0 { '-' } else { '+' };
    format!("{mantissa}e{sign}{:02}", exponent.unsigned_abs())
}

fn format_exponent(value: f64, precision: usize, is_alternate: bool) -> String {
    let (mantissa, exponent) = split_exponent(value, precision);
    let point = if precision == 0 && is_alternate { "." } else { "" };
    join_exponent(&format!("{mantissa}{point}"), exponent)
}

fn format_general(value: f64, precision: usize, is_alternate: bool) -> String {
    let (mantissa, exponent) = split_exponent(value, precision - 1);
    let is_fixed = (-4..precision as i32).contains(&exponent);
    let mut text = if is_fixed {
        format_fixed(value, (precision as i32 - 1 - exponent) as usize, false)
    } else {
        mantissa
    };
    if is_alternate {
        if !text.contains('.') {
            text.push('.');
        }
    } else if text.contains('.') {
        text.truncate(text.trim_end_matches('0').trim_end_matches('.').len());
    }
    if is_fixed { text } else { join_exponent(&text, exponent) }
}

/// `%a` without a width and a precision.
pub fn format_hex_float(value: f64) -> String {
    if value.is_nan() {
        return "nan".to_owned();
    }
    let sign = if value.is_sign_negative() { "-" } else { "" };
    if value.is_infinite() {
        return format!("{sign}inf");
    }
    let bits = value.to_bits();
    let fraction = bits & ((1 << 52) - 1);
    let exponent = (bits >> 52 & 0x7FF) as i32;
    match (exponent, fraction) {
        (0, 0) => format!("{sign}0x0.0p+0"),
        (0, _) => format!("{sign}0x0.{fraction:013x}p-1022"),
        _ => format!("{sign}0x1.{fraction:013x}p{:+}", exponent - 1023),
    }
}
